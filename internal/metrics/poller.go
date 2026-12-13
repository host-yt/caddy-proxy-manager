// Package metrics scrapes Caddy's /metrics endpoint on each enabled node
// and stores aggregate samples in node_traffic_samples.
//
// Caddy must have the `metrics` module configured (we enable it on the
// Admin API listener by default). The endpoint speaks the Prometheus
// text-format; we parse only the counters we care about.
package metrics

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// Use the same 32 MiB ceiling as Caddy admin API reads. Metrics are
// streamed, so the poller does not buffer the full response.
const maxMetricsResponseBytes = 32 << 20

// Sample is one snapshot of cumulative counters from a node.
type Sample struct {
	NodeID        int64
	RequestsTotal uint64
	ErrorsTotal   uint64 // 5xx + 4xx
	BytesInTotal  uint64
	BytesOutTotal uint64
	ActiveConns   uint32
}

// Poller polls every enabled node every Interval and writes a Sample.
type Poller struct {
	DB       func() *sql.DB
	Logger   *slog.Logger
	Interval time.Duration
	HC       *http.Client
}

// New returns a Poller with sane defaults. Use Run to start.
func New(db func() *sql.DB, logger *slog.Logger) *Poller {
	return &Poller{
		DB:       db,
		Logger:   logger,
		Interval: 60 * time.Second,
		HC:       &http.Client{Timeout: 5 * time.Second},
	}
}

// Run blocks until ctx is done. Spawned from main as a goroutine.
func (p *Poller) Run(ctx context.Context) {
	t := time.NewTicker(p.Interval)
	defer t.Stop()
	// Warm up so the first sample lands quickly.
	p.tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.tick(ctx)
		}
	}
}

func (p *Poller) tick(ctx context.Context) {
	db := p.DB()
	if db == nil {
		return
	}
	type node struct {
		id  int64
		url string
	}
	rows, err := db.QueryContext(ctx,
		"SELECT id, api_url FROM caddy_nodes WHERE is_enabled = 1")
	if err != nil {
		p.Logger.Warn("metrics: list nodes", "err", err)
		return
	}
	var nodes []node
	for rows.Next() {
		var n node
		if err := rows.Scan(&n.id, &n.url); err == nil {
			nodes = append(nodes, n)
		}
	}
	rows.Close()

	for _, n := range nodes {
		s, err := p.scrape(ctx, n.id, n.url)
		if err != nil {
			p.Logger.Debug("metrics scrape failed", "node_id", n.id, "err", err)
			continue
		}
		if _, err := db.ExecContext(ctx,
			`INSERT INTO node_traffic_samples
			   (node_id, requests_total, errors_total, bytes_in_total, bytes_out_total, active_conns)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			s.NodeID, s.RequestsTotal, s.ErrorsTotal, s.BytesInTotal, s.BytesOutTotal, s.ActiveConns,
		); err != nil {
			p.Logger.Warn("metrics: insert sample", "node_id", n.id, "err", err)
		}
	}

	// Prune: keep 14 days of samples (≈20k rows per node at 60s interval).
	_, _ = db.ExecContext(ctx,
		"DELETE FROM node_traffic_samples WHERE sampled_at < ("+store.DateSub(14, "DAY")+")")
}

func (p *Poller) scrape(ctx context.Context, nodeID int64, apiURL string) (Sample, error) {
	url := strings.TrimRight(apiURL, "/") + "/metrics"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Sample{}, err
	}
	resp, err := p.HC.Do(req)
	if err != nil {
		return Sample{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return Sample{}, fmt.Errorf("status %d", resp.StatusCode)
	}
	// The default HTTP transport may already have decoded gzip in resp.Body.
	return parse(resp.Body, nodeID, maxMetricsResponseBytes)
}

// parse reads Prometheus text format and extracts node-level Caddy counters.
func parse(r io.Reader, nodeID int64, maxBytes int64) (Sample, error) {
	s := Sample{NodeID: nodeID}
	// Read one extra byte to distinguish a complete scrape at the limit from
	// one truncated by the limit.
	body := &io.LimitedReader{R: r, N: maxBytes + 1}
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		name, val, ok := splitMetric(line)
		if !ok {
			continue
		}
		switch {
		case startsWith(name, "caddy_http_requests_total"):
			s.RequestsTotal += uint64(val)
		case startsWith(name, "caddy_http_response_size_bytes_sum"):
			s.BytesOutTotal += uint64(val)
		case startsWith(name, "caddy_http_request_size_bytes_sum"):
			s.BytesInTotal += uint64(val)
		case startsWith(name, "caddy_http_requests_in_flight"):
			s.ActiveConns += uint32(val)
		case startsWith(name, "caddy_http_request_errors_total"):
			s.ErrorsTotal += uint64(val)
		}
	}
	if body.N == 0 {
		return Sample{}, fmt.Errorf("metrics response exceeds %d bytes", maxBytes)
	}
	if err := sc.Err(); err != nil {
		return Sample{}, err
	}
	return s, nil
}

// splitMetric parses a single Prometheus line:
//
//	metric_name{labels...} VALUE [TIMESTAMP]
//
// Label values are ignored because samples contain only node totals.
func splitMetric(line string) (string, float64, bool) {
	// Identity ends at the label block's '}' (label values may hold spaces) or
	// the first space; the value is the first field after it, not the last.
	var head, tail string
	if j := strings.LastIndexByte(line, '}'); j >= 0 {
		head, tail = line[:j+1], line[j+1:]
	} else if sp := strings.IndexAny(line, " \t"); sp >= 0 {
		head, tail = line[:sp], line[sp:]
	} else {
		return "", 0, false
	}
	fields := strings.Fields(tail)
	if len(fields) < 1 || len(fields) > 2 {
		return "", 0, false
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return "", 0, false
	}

	if i := strings.IndexByte(head, '{'); i > 0 {
		head = head[:i]
	}
	return strings.TrimSpace(head), v, true
}

func startsWith(s, prefix string) bool { return strings.HasPrefix(s, prefix) }
