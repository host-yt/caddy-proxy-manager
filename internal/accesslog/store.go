// Package accesslog stores and retrieves per-host Caddy access log entries.
// Entries are kept in the host_access_log table; the table is pruned to the
// most recent MaxPerRoute rows per route on each insert.
package accesslog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

const defaultMaxPerRoute = 500

// Entry is one access-log record.
type Entry struct {
	ID        int64
	RouteID   int64
	Binding   string `json:"-"`
	host      string // normalized matcher input, used only during ingest
	TS        time.Time
	Method    string
	URI       string
	Status    int
	LatencyMS int
	RemoteIP  string
	UserAgent string
	BytesResp int64
	BytesReq  int64
	Proto     string
	Country   string
	ASNOrg    string
}

// Store persists and reads access log entries.
type Store struct {
	db          func() *sql.DB
	MaxPerRoute int // rows retained per route; defaults to 500 when 0
}

// New returns a Store backed by db with configurable per-route retention limit.
// maxPerRoute <= 0 defaults to 500.
func New(db func() *sql.DB, maxPerRoute int) *Store {
	if maxPerRoute <= 0 {
		maxPerRoute = defaultMaxPerRoute
	}
	return &Store{db: db, MaxPerRoute: maxPerRoute}
}

// RollupBucket is one hourly aggregate row from log_rollups.
type RollupBucket struct {
	BucketStart  time.Time
	Requests     int64
	Errors4xx    int64
	Errors5xx    int64
	LatencySumMs int64
	LatencyMaxMs int64
	BytesResp    int64
	BytesReq     int64
}

// ErrDuplicateBatch reports a batch id already committed; nothing was written.
var ErrDuplicateBatch = errors.New("accesslog: duplicate batch")

// batchLedgerTTL bounds how long a batch id is remembered; agent retries come
// within seconds, so this only has to outlive a long panel outage.
const batchLedgerTTL = 48 // hours

// Insert appends one entry; see InsertBatch.
func (s *Store) Insert(ctx context.Context, e Entry) error {
	return s.InsertBatch(ctx, "", []Entry{e})
}

// InsertBatch writes the entries and their hourly rollups in one transaction,
// then trims each touched route to MaxPerRoute rows. All-or-nothing, so a
// failed batch can be retried whole without double counting; prune is best-effort.
// A non-empty batchID is recorded in the same tx: a resend after a lost ack
// returns ErrDuplicateBatch instead of counting twice.
func (s *Store) InsertBatch(ctx context.Context, batchID string, es []Entry) error {
	return s.insertBatch(ctx, batchID, es, nil, 0)
}

type routeGeneration struct {
	binding string
	since   time.Time
	prefix  string
	names   map[string]bool
}

type release struct {
	prefix   string
	boundary bool
	at       time.Time
}

// RouteOwnership caches matcher cutoffs and locked routes for one transaction.
type RouteOwnership struct {
	hosts  map[string][]release
	routes map[int64]routeGeneration
}

func wildcardHost(host string) string {
	if _, parent, ok := strings.Cut(host, "."); ok {
		return "*." + parent
	}
	return ""
}

// LoadRouteOwnership fetches both exact and wildcard cutoffs for the batch.
func LoadRouteOwnership(ctx context.Context, tx *sql.Tx, n int, hostAt func(int) string) (RouteOwnership, error) {
	return loadCutoffs(ctx, tx, n, hostAt, 0)
}

// LoadNodeReleases fetches former matchers for one authenticated node.
func LoadNodeReleases(ctx context.Context, tx *sql.Tx, nodeID int64, hosts []string) (RouteOwnership, error) {
	if nodeID <= 0 {
		return RouteOwnership{}, nil
	}
	return loadCutoffs(ctx, tx, len(hosts), func(i int) string { return hosts[i] }, nodeID)
}

func loadCutoffs(ctx context.Context, tx *sql.Tx, n int, hostAt func(int) string, nodeID int64) (RouteOwnership, error) {
	m := RouteOwnership{make(map[string][]release), make(map[int64]routeGeneration)}
	var args []any
	add := func(host string) {
		if _, seen := m.hosts[host]; !seen && host != "" {
			m.hosts[host] = nil
			args = append(args, host)
		}
	}
	for i := range n {
		host := hostAt(i)
		add(host)
		add(wildcardHost(host))
	}
	for chunk := range slices.Chunk(args, 500) {
		if err := m.loadHosts(ctx, tx, chunk, nodeID); err != nil {
			return m, err
		}
	}
	return m, nil
}

func (m RouteOwnership) loadHosts(ctx context.Context, tx *sql.Tx, args []any, nodeID int64) error {
	query := "SELECT host, path_prefix, segment_only, released_at FROM telemetry_host_cutoffs WHERE host IN (HOSTS)"
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")
	if nodeID > 0 {
		query = "SELECT host, path_prefix, segment_only, released_at FROM telemetry_node_releases WHERE node_id = ? AND host IN (HOSTS)"
		args = append([]any{nodeID}, args...)
	}
	query = strings.Replace(query, "HOSTS", placeholders, 1)
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var host string
		var r release
		if err := rows.Scan(&host, &r.prefix, &r.boundary, &r.at); err != nil {
			return err
		}
		m.hosts[host] = append(m.hosts[host], r)
	}
	return rows.Err()
}

// Released reports whether the request matched a route at or before its release.
func (m RouteOwnership) Released(host, path string, ts time.Time) bool {
	for _, name := range []string{host, wildcardHost(host)} {
		for _, r := range m.hosts[name] {
			if ts.Unix() <= r.at.Unix() && MatchesPath(path, r.prefix, r.boundary) {
				return true
			}
		}
	}
	return false
}

// Accept checks the current matcher and its ownership interval. The first
// second is ambiguous because route timestamps have whole-second precision.
func (m RouteOwnership) Accept(ctx context.Context, tx *sql.Tx, id int64, binding, host, path string, ts time.Time) (bool, error) {
	current, ok := m.routes[id]
	if !ok {
		var verified sql.NullTime
		var domain, aliases string
		err := tx.QueryRowContext(ctx,
			`SELECT route_binding, created_at, telemetry_since, COALESCE(path_prefix,''), domain, COALESCE(aliases_verified,'')
			 FROM routes WHERE id = ?`+store.ForUpdate(), id).
			Scan(&current.binding, &current.since, &verified, &current.prefix, &domain, &aliases)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		if verified.Valid && verified.Time.After(current.since) {
			current.since = verified.Time
		}
		current.names = map[string]bool{NormalizeHost(domain): true}
		for _, alias := range splitHostList(aliases) {
			current.names[NormalizeHost(alias)] = true
		}
		m.routes[id] = current
	}
	if current.since.IsZero() || current.binding != binding || ts.Unix() <= current.since.Unix() {
		return false, nil
	}
	// Within one host a longer path already outranked the changed prefix.
	// Exact names always outrank wildcard matches, regardless of path length.
	blocked := func(name string, sameHost bool) bool {
		for _, r := range m.hosts[name] {
			if sameHost && current.prefix != "/" && len(current.prefix) > len(r.prefix) {
				continue
			}
			if ts.Unix() <= r.at.Unix() && MatchesPath(path, r.prefix, r.boundary) {
				return true
			}
		}
		return false
	}
	if current.names[host] {
		return !blocked(host, true), nil
	}
	wildcard := wildcardHost(host)
	return current.names[wildcard] && !blocked(host, false) && !blocked(wildcard, true), nil
}

// Quarantine must commit with the replay ledger so a failed copy can be retried.
func Quarantine(ctx context.Context, tx *sql.Tx, kind string, nodeID int64, hash, host string, record any) error {
	payload, err := json.Marshal(record)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO telemetry_quarantine (kind,node_id,source_hash,host,payload)
		VALUES (?,?,?,?,?)`, kind, nodeID, hash, host, string(payload))
	return err
}

func (s *Store) insertBatch(ctx context.Context, batchID string, es []Entry, bindings map[int64]string, nodeID int64) error {
	db := s.db()
	if len(es) == 0 {
		return nil
	}
	if db == nil {
		return errors.New("accesslog: database unavailable")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if batchID != "" {
		res, err := tx.ExecContext(ctx, store.InsertOrIgnore()+" INTO access_log_batches (batch_hash) VALUES (?)", batchID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrDuplicateBatch
		}
	}
	ins, err := tx.PrepareContext(ctx,
		`INSERT INTO host_access_log (route_id,ts,method,uri,status,latency_ms,remote_ip,user_agent,bytes_resp,bytes_req,proto,country,asn_org)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = ins.Close() }()
	roll, err := tx.PrepareContext(ctx, rollupUpsertQuery())
	if err != nil {
		return err
	}
	defer func() { _ = roll.Close() }()
	routes := map[int64]bool{}
	ownership, err := LoadRouteOwnership(ctx, tx, len(es), func(i int) string {
		if es[i].RouteID == 0 {
			return ""
		}
		return es[i].host
	})
	if err != nil {
		return err
	}
	history, err := loadCutoffs(ctx, tx, len(es), func(i int) string {
		if es[i].RouteID != 0 {
			return ""
		}
		return es[i].host
	}, nodeID)
	if err != nil {
		return err
	}
	for i, e := range es {
		if bindings != nil {
			path, _, _ := strings.Cut(e.URI, "?")
			ok := false
			if e.RouteID == 0 {
				if !history.Released(e.host, path, e.TS) {
					continue
				}
			} else {
				ok, err = ownership.Accept(ctx, tx, e.RouteID, bindings[e.RouteID], e.host, path, e.TS)
				if err != nil {
					return err
				}
			}
			if !ok {
				e.URI = RedactURI(e.URI)
				e.RouteID = 0
				if err := Quarantine(ctx, tx, "access", nodeID, batchID, e.host, e); err != nil {
					return err
				}
				es[i].RouteID = 0 // Omit from the live feed too.
				continue
			}
		}
		if _, err := ins.ExecContext(ctx,
			e.RouteID, e.TS, e.Method, RedactURI(e.URI), e.Status, e.LatencyMS, e.RemoteIP, e.UserAgent, e.BytesResp, e.BytesReq, e.Proto, e.Country, e.ASNOrg,
		); err != nil {
			return err
		}
		var e4xx, e5xx int
		if e.Status >= 400 && e.Status <= 499 {
			e4xx = 1
		} else if e.Status >= 500 {
			e5xx = 1
		}
		bucket := e.TS.UTC().Truncate(time.Hour)
		if _, err := roll.ExecContext(ctx,
			e.RouteID, bucket, e4xx, e5xx, e.LatencyMS, e.LatencyMS, e.BytesResp, e.BytesReq,
		); err != nil {
			return err
		}
		routes[e.RouteID] = true
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for id := range routes {
		s.prune(ctx, db, id)
	}
	if batchID != "" {
		_, _ = db.ExecContext(ctx, "DELETE FROM access_log_batches WHERE created_at < "+store.DateSubParam("HOUR"), batchLedgerTTL)
	}
	return nil
}

func rollupUpsertQuery() string {
	if store.Driver() == "sqlite3" {
		return `INSERT INTO log_rollups (route_id,bucket_start,requests,errors_4xx,errors_5xx,latency_sum_ms,latency_max_ms,bytes_resp,bytes_req) VALUES (?,?,1,?,?,?,?,?,?)
 ON CONFLICT(route_id,bucket_start) DO UPDATE SET requests=requests+1,errors_4xx=errors_4xx+excluded.errors_4xx,errors_5xx=errors_5xx+excluded.errors_5xx,latency_sum_ms=latency_sum_ms+excluded.latency_sum_ms,latency_max_ms=MAX(latency_max_ms,excluded.latency_max_ms),bytes_resp=bytes_resp+excluded.bytes_resp,bytes_req=bytes_req+excluded.bytes_req`
	}
	return `INSERT INTO log_rollups (route_id,bucket_start,requests,errors_4xx,errors_5xx,latency_sum_ms,latency_max_ms,bytes_resp,bytes_req) VALUES (?,?,1,?,?,?,?,?,?)
 ON DUPLICATE KEY UPDATE requests=requests+1,errors_4xx=errors_4xx+VALUES(errors_4xx),errors_5xx=errors_5xx+VALUES(errors_5xx),latency_sum_ms=latency_sum_ms+VALUES(latency_sum_ms),latency_max_ms=GREATEST(latency_max_ms,VALUES(latency_max_ms)),bytes_resp=bytes_resp+VALUES(bytes_resp),bytes_req=bytes_req+VALUES(bytes_req)`
}

// prune keeps only the MaxPerRoute most recent rows of a route (best-effort).
func (s *Store) prune(ctx context.Context, db *sql.DB, routeID int64) {
	_, _ = db.ExecContext(ctx,
		`DELETE FROM host_access_log
		 WHERE route_id = ?
		   AND id NOT IN (
		       SELECT id FROM (
		           SELECT id FROM host_access_log
		           WHERE route_id = ?
		           ORDER BY ts DESC, id DESC
		           LIMIT ?
		       ) sub
		   )`,
		routeID, routeID, s.MaxPerRoute,
	)
}

// RollupSeries returns hourly buckets in [from,to] for one route, ascending.
func (s *Store) RollupSeries(ctx context.Context, routeID int64, from, to time.Time) ([]RollupBucket, error) {
	db := s.db()
	if db == nil {
		return nil, nil
	}
	rows, err := db.QueryContext(ctx,
		`SELECT bucket_start,requests,errors_4xx,errors_5xx,latency_sum_ms,latency_max_ms,bytes_resp,COALESCE(bytes_req,0)
		 FROM log_rollups
		 WHERE route_id=? AND bucket_start>=? AND bucket_start<=?
		 ORDER BY bucket_start ASC`,
		routeID, from.UTC(), to.UTC(),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RollupBucket
	for rows.Next() {
		var b RollupBucket
		if err := rows.Scan(&b.BucketStart, &b.Requests, &b.Errors4xx, &b.Errors5xx, &b.LatencySumMs, &b.LatencyMaxMs, &b.BytesResp, &b.BytesReq); err == nil {
			out = append(out, b)
		}
	}
	return out, rows.Err()
}

// RollupSummary aggregates all buckets >= since for one route.
// Avg latency = LatencySumMs/Requests (caller computes).
func (s *Store) RollupSummary(ctx context.Context, routeID int64, since time.Time) (RollupBucket, error) {
	db := s.db()
	if db == nil {
		return RollupBucket{}, nil
	}
	var b RollupBucket
	err := db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(requests),0),COALESCE(SUM(errors_4xx),0),COALESCE(SUM(errors_5xx),0),
		        COALESCE(SUM(latency_sum_ms),0),COALESCE(MAX(latency_max_ms),0),
		        COALESCE(SUM(bytes_resp),0),COALESCE(SUM(bytes_req),0)
		 FROM log_rollups
		 WHERE route_id=? AND bucket_start>=?`,
		routeID, since.UTC(),
	).Scan(&b.Requests, &b.Errors4xx, &b.Errors5xx, &b.LatencySumMs, &b.LatencyMaxMs, &b.BytesResp, &b.BytesReq)
	return b, err
}

// Recent returns the last n entries for a route, newest first.
func (s *Store) Recent(ctx context.Context, routeID int64, n int) ([]Entry, error) {
	db := s.db()
	if db == nil {
		return nil, nil
	}
	if n <= 0 {
		n = 100
	} else if n > s.MaxPerRoute {
		n = s.MaxPerRoute
	}
	rows, err := db.QueryContext(ctx,
		`SELECT id,route_id,ts,method,uri,status,latency_ms,remote_ip,user_agent,bytes_resp,bytes_req,proto,country,asn_org
		 FROM host_access_log
		 WHERE route_id = ?
		 ORDER BY ts DESC, id DESC
		 LIMIT ?`,
		routeID, n,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.RouteID, &e.TS,
			&e.Method, &e.URI, &e.Status, &e.LatencyMS, &e.RemoteIP, &e.UserAgent,
			&e.BytesResp, &e.BytesReq, &e.Proto, &e.Country, &e.ASNOrg,
		); err == nil {
			out = append(out, e)
		}
	}
	return out, rows.Err()
}

// Filter constrains a Filtered query. Zero values are ignored.
type Filter struct {
	StatusMin  int
	StatusMax  int
	Method     string
	RemoteIP   string
	URIPattern string // SQL LIKE pattern; % wildcards are added if no % present
	From       time.Time
	To         time.Time
	Limit      int
	Offset     int    // pagination offset (rows to skip), 0 = first page
	Sort       string // "" | "time" newest first; "status_desc"; "status_asc"
	Country    string // ISO2 code filter, empty = no filter
	ASNOrg     string // LIKE substring on asn_org, empty = no filter
}

// where builds the shared WHERE conditions + args for Filtered/FilteredCount so
// the row query and the count query can never drift apart.
func (f Filter) where(routeID int64) ([]string, []any) {
	var conds []string
	var args []any
	conds = append(conds, "route_id = ?")
	args = append(args, routeID)

	if f.StatusMin > 0 {
		conds = append(conds, "status >= ?")
		args = append(args, f.StatusMin)
	}
	if f.StatusMax > 0 {
		conds = append(conds, "status <= ?")
		args = append(args, f.StatusMax)
	}
	if f.Method != "" {
		m := f.Method
		if len(m) > 16 {
			m = m[:16]
		}
		conds = append(conds, "method = ?")
		args = append(args, strings.ToUpper(m))
	}
	if f.RemoteIP != "" {
		ip := f.RemoteIP
		if len(ip) > 64 {
			ip = ip[:64]
		}
		conds = append(conds, "remote_ip = ?")
		args = append(args, ip)
	}
	if f.URIPattern != "" {
		pat := f.URIPattern
		if len(pat) > 500 {
			pat = pat[:500]
		}
		// Escape SQL LIKE special chars so _ is literal, not single-char wildcard.
		pat = strings.ReplaceAll(pat, `\`, `\\`)
		pat = strings.ReplaceAll(pat, "_", `\_`)
		if !strings.Contains(pat, "%") {
			pat = "%" + pat + "%"
		}
		conds = append(conds, `uri LIKE ? `+store.LikeEscapeBackslash())
		args = append(args, pat)
	}
	if f.Country != "" {
		conds = append(conds, "country = ?")
		args = append(args, strings.ToUpper(f.Country))
	}
	if f.ASNOrg != "" {
		org := f.ASNOrg
		if len(org) > 128 {
			org = org[:128]
		}
		org = strings.ReplaceAll(org, `\`, `\\`)
		org = strings.ReplaceAll(org, "_", `\_`)
		if !strings.Contains(org, "%") {
			org = "%" + org + "%"
		}
		conds = append(conds, `asn_org LIKE ? `+store.LikeEscapeBackslash())
		args = append(args, org)
	}
	if !f.From.IsZero() {
		conds = append(conds, "ts >= ?")
		args = append(args, f.From)
	}
	if !f.To.IsZero() {
		conds = append(conds, "ts <= ?")
		args = append(args, f.To)
	}
	return conds, args
}

// orderBy maps the Sort field to a safe ORDER BY clause (never interpolates
// user input - only fixed column lists).
func (f Filter) orderBy() string {
	switch f.Sort {
	case "status_desc":
		return "status DESC, ts DESC, id DESC"
	case "status_asc":
		return "status ASC, ts DESC, id DESC"
	default:
		return "ts DESC, id DESC"
	}
}

// MaxExportRows is the hard cap for Filtered when Limit exceeds maxPerHost.
const MaxExportRows = 50_000

// Filtered returns entries for a route matching f, newest first.
func (s *Store) Filtered(ctx context.Context, routeID int64, f Filter) ([]Entry, error) {
	db := s.db()
	if db == nil {
		return nil, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	} else if limit > MaxExportRows {
		limit = MaxExportRows
	}

	conds, args := f.where(routeID)

	q := `SELECT id,route_id,ts,method,uri,status,latency_ms,remote_ip,user_agent,bytes_resp,bytes_req,proto,country,asn_org
	      FROM host_access_log
	      WHERE ` + strings.Join(conds, " AND ") + `
	      ORDER BY ` + f.orderBy() + `
	      LIMIT ?`
	args = append(args, limit)
	if f.Offset > 0 {
		q += ` OFFSET ?`
		args = append(args, f.Offset)
	}

	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.RouteID, &e.TS,
			&e.Method, &e.URI, &e.Status, &e.LatencyMS, &e.RemoteIP, &e.UserAgent,
			&e.BytesResp, &e.BytesReq, &e.Proto, &e.Country, &e.ASNOrg,
		); err == nil {
			out = append(out, e)
		}
	}
	return out, rows.Err()
}

// FilteredCount returns the total rows matching f (ignoring limit/offset), for
// paginating the host-logs table.
func (s *Store) FilteredCount(ctx context.Context, routeID int64, f Filter) (int64, error) {
	db := s.db()
	if db == nil {
		return 0, nil
	}
	conds, args := f.where(routeID)
	q := `SELECT COUNT(*) FROM host_access_log WHERE ` + strings.Join(conds, " AND ")
	var n int64
	err := db.QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}
