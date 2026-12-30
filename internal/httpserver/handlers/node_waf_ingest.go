package handlers

// NodeWAFIngestHandler serves POST /api/node/waf/events.
//
// JSON contract for the custom Caddy WAF module (POST body, Content-Type: application/json):
//
//	{
//	  "events": [
//	    {
//	      "ts":        "2006-01-02T15:04:05Z",  // RFC 3339; required
//	      "severity":  "low|medium|high|critical", // required; capped 16 chars
//	      "rule_id":   "OWASP-CRS-930100",         // required; capped 128 chars
//	      "action":    "detected|blocked",          // required; capped 16 chars
//	      "remote_ip": "1.2.3.4",                  // capped 64 chars
//	      "host":      "example.com",              // capped 255 chars
//	      "uri":       "/path?q=1",               // capped 512 chars
//	      "message":   "SQL injection attempt",   // capped 512 chars
//	      "route_id":  42,                         // optional; must be a route served by THIS node, else dropped
//	      "tx_id":     "FtOIiOOzqTxjyCIl"          // optional Coraza transaction id; replay-dedup key
//	    }
//	  ]
//	}
//
// Auth: Bearer <node_agent_token> (same per-node token used by /api/node/wg/*
// and /api/node/geoip/*). No separate ingest token or new migration needed.
// A batch may contain up to maxWAFBatchSize events; excess events are rejected
// and the response body indicates the accepted count.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/host-yt/caddy-proxy-manager/internal/accesslog"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/wafevents"
)

const maxWAFBatchSize = 500

// wafSeenKeep caps the dedup ledger to its newest N rows. Chosen well above the
// visible event ceiling (maxPerRoute=10k per route) so a replay can never re-show
// a still-visible event, yet bounded (~8MB). The durable offset
// (HPG_AGENT_STATE_DIR) is the primary replay guard; this ledger is the backstop.
const wafSeenKeep = 100_000

// wafSeenPruneEvery throttles the ledger prune so it runs ~hourly, not per batch.
const wafSeenPruneEvery = time.Hour

// wafSeenLastPrune is the unix-seconds timestamp of the last ledger prune.
var wafSeenLastPrune atomic.Int64

// wafIngestSem bounds concurrent ingest handlers. Ingest detaches from request
// cancellation (context.WithoutCancel), so a disconnecting client no longer sheds
// load; this cap stops detached 30s handlers piling up and draining the DB pool
// under a node retry storm.
var wafIngestSem = make(chan struct{}, 8)

// validSeverities and validActions constrain free-text fields to known values.
var (
	validSeverities = map[string]struct{}{"low": {}, "medium": {}, "high": {}, "critical": {}}
	validActions    = map[string]struct{}{"detected": {}, "blocked": {}}
)

// wafMetrics is the subset of obs.Metrics used by NodeWAFIngestHandler.
type wafMetrics interface {
	WAFEvent(severity, action string)
}

// NodeWAFIngestHandler receives WAF events from node-local custom Caddy modules.
type NodeWAFIngestHandler struct {
	DB        func() *sql.DB
	WAFEvents *wafevents.Store
	Logger    *slog.Logger
	Metrics   wafMetrics
	PanelHost string
}

// authNode verifies the per-node bearer token against caddy_nodes.agent_token_hash.
// Header only - a query-string token would leak into access/proxy logs (NODE_WG-03).
// Returns the validated nodeID (>0) or 0 on failure (HTTP error already written).
func (h *NodeWAFIngestHandler) authNode(w http.ResponseWriter, r *http.Request) int64 {
	token := ""
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		token = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	if token == "" {
		http.Error(w, "missing node_token", http.StatusUnauthorized)
		return 0
	}
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return 0
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var nodeID int64
	if err := db.QueryRowContext(ctx,
		`SELECT id FROM caddy_nodes WHERE agent_token_hash IS NOT NULL AND agent_token_hash = SHA2(?, 256) LIMIT 1`,
		token).Scan(&nodeID); err != nil {
		h.Logger.Warn("waf ingest node token mismatch", "ip", security.ClientIP(r), "token_fp", tokenFingerprint(token))
		http.Error(w, "denied", http.StatusForbidden)
		return 0
	}
	return nodeID
}

// wafIngestItem is one event in the incoming batch.
type wafIngestItem struct {
	TS       string `json:"ts"`
	Severity string `json:"severity"`
	RuleID   string `json:"rule_id"`
	Action   string `json:"action"`
	RemoteIP string `json:"remote_ip"`
	Host     string `json:"host"`
	URI      string `json:"uri"`
	Message  string `json:"message"`
	RouteID  int64  `json:"route_id"`
	TxID     string `json:"tx_id"` // Coraza transaction id; absent from older agents
}

// Ingest handles POST /api/node/waf/events.
func (h *NodeWAFIngestHandler) Ingest(w http.ResponseWriter, r *http.Request) {
	nodeID := h.authNode(w, r)
	if nodeID == 0 {
		return
	}
	if h.WAFEvents == nil {
		http.Error(w, "waf store unavailable", http.StatusServiceUnavailable)
		return
	}

	// Shed load past the concurrency cap: 503 tells the node to retry the same
	// backlog later rather than opening yet another detached handler.
	select {
	case wafIngestSem <- struct{}{}:
		defer func() { <-wafIngestSem }()
	default:
		http.Error(w, "ingest busy", http.StatusServiceUnavailable)
		return
	}

	// Cap body sized to the batch limit (~few KB/event) to bound memory before parse.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	items, err := decodeWAFBatch(r.Body)
	if err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	// Detach from the request context so the batch still commits if the node-agent
	// hits its own client timeout and disconnects mid-insert. Otherwise every
	// remaining insert failed with "context canceled", nothing committed, and the
	// node-agent re-shipped the same backlog forever (a self-sustaining loop).
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()

	// One route-index load per batch: the per-event resolve query plus per-event
	// insert tx cost ~2000 sequential round trips and overran the 30s budget.
	idx, err := h.loadRouteIndex(ctx, nodeID)
	if err != nil {
		h.Logger.Warn("waf ingest route index", "err", err)
		// A retry can recover attribution before the replay key is recorded.
		http.Error(w, "ingest incomplete; retry", http.StatusServiceUnavailable)
		return
	}

	source := sql.NullInt64{Int64: nodeID, Valid: true}
	evs := make([]wafevents.Event, 0, len(items))
	keys := make([]string, 0, len(items))
	legacy := make([]string, 0, len(items))
	for _, item := range items {
		e, ok := toWAFEvent(item)
		if !ok {
			continue // skip items missing required fields or with invalid values
		}
		// Attribute the event to a route on THIS node. Trust nothing from the
		// client: resolve server-side from the authenticated nodeID + the event's
		// host/uri (Coraza does not emit a route id). Keep the original matcher
		// inputs for released routes too, excluding the reserved panel host.
		host := accesslog.NormalizeHost(item.Host)
		if entries, found := idx[host]; !found || entries != nil {
			e.RouteHost = host
			e.RoutePath, _, _ = strings.Cut(item.URI, "?")
		}
		if route := idx.lookup(item.Host, item.URI); route.id > 0 {
			e.RouteID = sql.NullInt64{Int64: route.id, Valid: true}
			e.RouteBinding = &route.binding
		} else {
			e.RouteID = sql.NullInt64{}
		}
		e.NodeID = source
		evs = append(evs, e)
		keys = append(keys, wafEventKey(nodeID, e, item.TxID))
		// An agent upgraded to send tx_id re-reads lines the old one already
		// shipped: also match the legacy field-hash key so they stay dropped.
		lk := ""
		if item.TxID != "" {
			lk = wafEventKey(nodeID, e, "")
		}
		legacy = append(legacy, lk)
	}

	// Idempotent batch insert in ONE transaction: replays of already-ingested
	// lines (or ones cleared by an operator) are silently dropped, never re-created.
	inserted, insErr := h.WAFEvents.InsertBatchIfNew(ctx, evs, keys, legacy)
	if insErr != nil {
		h.Logger.Warn("waf ingest batch insert", "err", insErr)
	}
	accepted := 0
	prunedRoutes := map[sql.NullInt64]struct{}{}
	for i, ok := range inserted {
		if !ok {
			continue // duplicate / replay / already cleared
		}
		prunedRoutes[evs[i].RouteID] = struct{}{}
		if h.Metrics != nil {
			h.Metrics.WAFEvent(evs[i].Severity, evs[i].Action)
		}
		accepted++
	}

	// Prune once per distinct route, not per event: the maxPerRoute sort is far
	// too slow to run 500x within the ingest window. Fresh budget so a slow insert
	// loop can't starve the trim (it is the only bound on the rows just written).
	pctx, pcancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
	for rid := range prunedRoutes {
		if err := h.WAFEvents.Prune(pctx, source, rid); err != nil {
			h.Logger.Warn("waf ingest prune", "node_id", nodeID, "route_id", rid.Int64, "err", err)
		}
	}
	// Even a matched-only batch should trim legacy unmatched events.
	if _, unmatched := prunedRoutes[sql.NullInt64{}]; accepted > 0 && !unmatched {
		if err := h.WAFEvents.Prune(pctx, sql.NullInt64{}, sql.NullInt64{}); err != nil {
			h.Logger.Warn("waf ingest prune legacy unmatched", "err", err)
		}
	}
	pcancel()

	h.maybePruneHistory()

	// If the batch tx failed or the insert budget expired, the batch was not
	// stored. Return non-2xx so the node re-ships (committed rows dedup out)
	// instead of advancing its offset past un-inserted events and losing them.
	if ctx.Err() != nil || insErr != nil {
		http.Error(w, "ingest incomplete; retry", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	// Intentionally minimal response - caller only needs the accepted count.
	_, _ = w.Write([]byte(`{"accepted":` + itoa(int64(accepted)) + `}`))
}

// wafEventKey is the stable dedup identity of one event from one node. It must be
// deterministic across re-deliveries of the same Coraza audit line so the panel
// can drop replays. route_id is excluded on purpose: it is resolved server-side
// and may change over time, but the same line is still the same event.
//
// With a Coraza transaction id the key is node + txID + rule id: identical
// requests in the same second stay separate events, so WAF surge alerts count
// each one. Agents that send no txID keep the legacy whole-second field hash,
// byte-identical so ledger entries recorded before the upgrade still match.
func wafEventKey(nodeID int64, e wafevents.Event, txID string) string {
	const sep = "\x1f" // unit separator: cannot appear in the parsed fields
	parts := []string{
		strconv.FormatInt(nodeID, 10),
		e.TS.UTC().Format(time.RFC3339),
		e.RuleID, e.Action, e.RemoteIP, e.Host, e.URI, e.Message,
	}
	if txID != "" {
		parts = []string{strconv.FormatInt(nodeID, 10), "tx", txID, e.RuleID}
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, sep)))
	return hex.EncodeToString(sum[:])
}

// Sweep former placements alongside the hourly ledger prune, off the request
// path. The CAS guard means concurrent ingests never double-run.
func (h *NodeWAFIngestHandler) maybePruneHistory() {
	if h.WAFEvents == nil {
		return
	}
	now := time.Now()
	last := wafSeenLastPrune.Load()
	if last != 0 && now.Unix()-last < int64(wafSeenPruneEvery/time.Second) {
		return
	}
	if !wafSeenLastPrune.CompareAndSwap(last, now.Unix()) {
		return // another request is pruning
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := h.WAFEvents.PruneSeen(ctx, wafSeenKeep); err != nil {
			h.Logger.Warn("waf seen-ledger prune", "err", err)
		}
		cancel()
		ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := h.WAFEvents.PruneOrphans(ctx); err != nil {
			h.Logger.Warn("waf orphan prune", "err", err)
		}
	}()
}

// wafRouteEntry is one candidate route for a domain: id plus its path prefix.
type wafRouteEntry struct {
	id     int64
	prefix string
	// boundary mirrors the proxy matcher for stripped external prefixes:
	// /tok matches /tok and /tok/..., never /tokX (caddyapi BuildRoute).
	boundary bool
	binding  string
}

// wafRouteIndex maps lowercase domain to its routes, longest path_prefix first,
// so a whole batch resolves in memory instead of one SQL query per event.
type wafRouteIndex map[string][]wafRouteEntry

// splitVerifiedAliases splits routes.aliases_verified (comma / whitespace).
func splitVerifiedAliases(s string) []string {
	if s == "" {
		return nil
	}
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ';'
	})
}

// loadRouteIndex loads every served route (serving status + verified domain, as
// in accesslog.LoadNodeRouteIndex) on nodeID in one query:
// the anchor placement plus every active-active fan-out peer. nodeID-scoped so
// a node can never attribute events to another node's routes, and fan-out aware
// so a peer serving the route does not lose attribution (events would otherwise
// land with a NULL route_id).
func (h *NodeWAFIngestHandler) loadRouteIndex(ctx context.Context, nodeID int64) (wafRouteIndex, error) {
	db := h.DB()
	if db == nil {
		return nil, sql.ErrConnDone
	}
	rows, err := db.QueryContext(ctx, `
		SELECT r.id, LOWER(r.domain), COALESCE(r.path_prefix,''), COALESCE(r.aliases_verified,''),
		       COALESCE(r.upstream_external,0) <> 0 AND COALESCE(r.strip_path_prefix,0) <> 0, r.route_binding
		  FROM routes r
		 WHERE (r.caddy_node_id = ?
		        OR EXISTS (SELECT 1 FROM route_node_assignments rna
		                    WHERE rna.route_id = r.id AND rna.node_id = ?))
		   AND r.status IN ('pending_dns','dns_ok','active','pending_ssl')
		   AND COALESCE(r.domain_verified, 0) = 1`, nodeID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	idx := wafRouteIndex{}
	add := func(host string, ent wafRouteEntry) {
		host = accesslog.NormalizeHost(host)
		if host != "" {
			idx[host] = append(idx[host], ent)
		}
	}
	for rows.Next() {
		var ent wafRouteEntry
		var dom, aliases string
		if rows.Scan(&ent.id, &dom, &ent.prefix, &aliases, &ent.boundary, &ent.binding) != nil {
			continue
		}
		add(dom, ent)
		// Proven aliases share the route's host matcher, so events arriving
		// under one belong to the same route.
		for _, a := range splitVerifiedAliases(aliases) {
			add(a, ent)
		}
	}
	// The panel self-route takes precedence over tenant aliases.
	if host := accesslog.NormalizeHost(h.PanelHost); host != "" {
		idx[host] = nil
	}
	// Longest prefix first preserves the old ORDER BY CHAR_LENGTH(...) DESC pick.
	for _, list := range idx {
		sort.SliceStable(list, func(a, b int) bool { return len(list[a].prefix) > len(list[b].prefix) })
	}
	return idx, rows.Err()
}

// resolve maps a WAF event's Host header + request path to a route id with the
// same semantics as the old per-event resolveRoute: strip :port, lowercase,
// longest matching path_prefix, fallback to a bare-domain (” or '/') route.
// Returns 0 when no route matches.
func (idx wafRouteIndex) resolve(host, uri string) int64 {
	return idx.lookup(host, uri).id
}

func (idx wafRouteIndex) lookup(host, uri string) wafRouteEntry {
	host = accesslog.NormalizeHost(host)
	if entries, found := idx[host]; host == "" || (found && entries == nil) {
		return wafRouteEntry{}
	}
	path := uri
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if ent := idx.match(host, path); ent.id != 0 {
		return ent
	}
	// Caddy falls through to a "*.zone" alias when no exact host route matches.
	if _, parent, ok := strings.Cut(host, "."); ok {
		return idx.match("*."+parent, path)
	}
	return wafRouteEntry{}
}

func (idx wafRouteIndex) match(host, path string) wafRouteEntry {
	var fallback wafRouteEntry
	for _, ent := range idx[host] {
		if ent.prefix == "" || ent.prefix == "/" {
			if fallback.id == 0 {
				fallback = ent
			}
			continue
		}
		if accesslog.MatchesPath(path, ent.prefix, ent.boundary) {
			return ent // longest prefix first (sorted at load)
		}
	}
	return fallback
}

// resolveRoute keeps the one-event API (attribution tests exercise it); Ingest
// resolves whole batches via loadRouteIndex to avoid a query per event.
func (h *NodeWAFIngestHandler) resolveRoute(ctx context.Context, nodeID int64, host, uri string) int64 {
	idx, err := h.loadRouteIndex(ctx, nodeID)
	if err != nil {
		return 0
	}
	return idx.resolve(host, uri)
}

// decodeWAFBatch stream-decodes the {"events":[...]} body one element at a time,
// stopping after maxWAFBatchSize so an oversized array is never fully buffered.
func decodeWAFBatch(body io.Reader) ([]wafIngestItem, error) {
	dec := json.NewDecoder(body)
	// Expect the opening object brace.
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	var items []wafIngestItem
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, _ := key.(string)
		if name != "events" {
			// Skip any other top-level value without buffering the array.
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, err
			}
			continue
		}
		// Opening array bracket.
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		for dec.More() {
			if len(items) >= maxWAFBatchSize {
				// Stop reading; excess events are rejected, not buffered.
				return items, nil
			}
			var item wafIngestItem
			if err := dec.Decode(&item); err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		// Closing array bracket.
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
	}
	return items, nil
}

// toWAFEvent maps one ingest item to wafevents.Event, returning false when
// required fields are missing or severity/action are not in the allowed set.
func toWAFEvent(item wafIngestItem) (wafevents.Event, bool) {
	if item.Severity == "" || item.RuleID == "" || item.Action == "" || item.TS == "" {
		return wafevents.Event{}, false
	}
	if _, ok := validSeverities[item.Severity]; !ok {
		return wafevents.Event{}, false
	}
	if _, ok := validActions[item.Action]; !ok {
		return wafevents.Event{}, false
	}

	ts, err := time.Parse(time.RFC3339, item.TS)
	if err != nil || ts.UTC().Year() < 1000 {
		// A malformed timestamp is a permanent data error - skip rather than guess.
		return wafevents.Event{}, false
	}

	// Legacy keys already excluded tunnel queries but included auth queries.
	if strings.HasPrefix(item.URI, "/api/wg/") {
		item.URI = accesslog.RedactURI(item.URI)
	}
	e := wafevents.Event{
		TS:       ts,
		Severity: item.Severity,
		RuleID:   trunc(item.RuleID, 128),
		Action:   item.Action,
		RemoteIP: trunc(item.RemoteIP, 64),
		Host:     trunc(item.Host, 255),
		URI:      trunc(item.URI, 512),
		Message:  trunc(item.Message, 512),
	}
	if item.RouteID > 0 {
		e.RouteID = sql.NullInt64{Int64: item.RouteID, Valid: true}
	}
	return e, true
}

// trunc caps s to at most n bytes on a rune boundary so a multi-byte rune is
// never cut mid-sequence (invalid utf8mb4 would otherwise reject the INSERT).
func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
