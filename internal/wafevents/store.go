// Package wafevents stores and retrieves WAF event records.
package wafevents

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/accesslog"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

const (
	maxPerRoute     = 10_000
	maxUnattributed = 20_000
)

// Event is one WAF event record.
type Event struct {
	ID             int64
	NodeID         sql.NullInt64
	RouteID        sql.NullInt64
	RouteBinding   *string `json:"-"`
	RouteHost      string  `json:"-"`
	RoutePath      string  `json:"-"` // before truncating the displayed URI
	TS             time.Time
	Severity       string
	RuleID         string
	Action         string
	RemoteIP       string
	Host           string
	URI            string
	Message        string
	CreatedAt      time.Time
	AcknowledgedAt sql.NullTime
	AcknowledgedBy sql.NullInt64
	// Suppressed is set by the query layer when an active suppression matches this event.
	Suppressed bool
}

// Suppression is one waf_rule_suppressions row.
type Suppression struct {
	ID        int64
	RuleID    string
	RouteID   sql.NullInt64
	Reason    string
	CreatedBy int64
	CreatedAt time.Time
	ExpiresAt sql.NullTime
}

// Store persists and reads WAF events.
type Store struct {
	db func() *sql.DB
}

// New returns a Store backed by db.
func New(db func() *sql.DB) *Store { return &Store{db: db} }

const insertEventSQL = `INSERT INTO waf_events (node_id,route_id,ts,severity,rule_id,action,remote_ip,host,uri,message)
	VALUES (?,?,?,?,?,?,?,?,?,?)`

// Bound the stored time and redact only after computing the replay key.
func (e Event) insertArgs() []any {
	ts := e.TS.UTC()
	if now := time.Now().UTC(); ts.After(now) {
		ts = now.Truncate(time.Second)
	}
	return []any{e.NodeID, e.RouteID, ts, e.Severity, e.RuleID, e.Action,
		e.RemoteIP, e.Host, accesslog.RedactURI(e.URI), e.Message}
}

// Insert appends one event and trims its node's history on a best-effort basis.
func (s *Store) Insert(ctx context.Context, e Event) error {
	db := s.db()
	if db == nil {
		return nil
	}
	if _, err := db.ExecContext(ctx, insertEventSQL, e.insertArgs()...); err != nil {
		return err
	}
	_ = s.Prune(ctx, e.NodeID, e.RouteID)
	return nil
}

// InsertIfNew stores an event only when its dedup key has not been seen before.
// The key is recorded in waf_seen_events (which "Clear events" never deletes),
// so a node-agent that re-ships its whole audit log - the cause of WAF events
// reappearing after a manual clear - can never resurrect cleared or pruned rows.
// Insert + ledger write share one transaction: a failed event insert rolls the
// ledger row back so the event is retried, not silently swallowed. Returns true
// when the event was newly stored.
//
// Per-route pruning is NOT done here: it is a sort over up to maxPerRoute rows
// and running it once per event made a 500-event batch exceed the ingest timeout
// (node-agent then retried the whole backlog forever). Callers prune once per
// distinct route after the batch via Prune.
func (s *Store) InsertIfNew(ctx context.Context, e Event, key string) (bool, error) {
	db := s.db()
	if db == nil {
		return false, nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	res, err := tx.ExecContext(ctx,
		store.InsertOrIgnore()+" INTO waf_seen_events (event_hash) VALUES (?)", key)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil // already ingested: drop the replay
	}
	if _, err := tx.ExecContext(ctx, insertEventSQL, e.insertArgs()...); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// Group unmatched hosts by source so a release on another node cannot
// quarantine this node's events. A normal ingest batch has one source.
func loadReleaseHistory(ctx context.Context, tx *sql.Tx, events []Event) (map[int64]accesslog.RouteOwnership, error) {
	hosts := make(map[int64][]string)
	for i := range events {
		e := &events[i]
		if e.RouteBinding == nil && e.NodeID.Valid && e.RouteHost != "" {
			hosts[e.NodeID.Int64] = append(hosts[e.NodeID.Int64], e.RouteHost)
		}
	}
	history := make(map[int64]accesslog.RouteOwnership, len(hosts))
	for nodeID, names := range hosts {
		releases, err := accesslog.LoadNodeReleases(ctx, tx, nodeID, names)
		if err != nil {
			return nil, err
		}
		history[nodeID] = releases
	}
	return history, nil
}

// InsertBatchIfNew is InsertIfNew for a whole batch in ONE transaction: one
// commit (fsync) total instead of one per event, which blew the 30s ingest
// budget at 500 events. The shared tx keeps ledger row + event insert atomic
// per event; on any error nothing commits, the node re-ships, and dedup drops
// the replays. inserted[i] reports whether events[i] was newly stored.
func (s *Store) InsertBatchIfNew(ctx context.Context, events []Event, keys, legacy []string) ([]bool, error) {
	if len(events) != len(keys) || len(events) != len(legacy) {
		return nil, errors.New("wafevents: events and keys length mismatch")
	}
	inserted := make([]bool, len(events))
	db := s.db()
	if db == nil || len(events) == 0 {
		return inserted, nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	seen, err := tx.PrepareContext(ctx,
		store.InsertOrIgnore()+" INTO waf_seen_events (event_hash) VALUES (?)")
	if err != nil {
		return nil, err
	}
	defer seen.Close()
	ins, err := tx.PrepareContext(ctx, insertEventSQL)
	if err != nil {
		return nil, err
	}
	defer ins.Close()
	ownership, err := accesslog.LoadRouteOwnership(ctx, tx, len(events), func(i int) string {
		if events[i].RouteBinding == nil {
			return ""
		}
		return events[i].RouteHost
	})
	if err != nil {
		return nil, err
	}
	history, err := loadReleaseHistory(ctx, tx, events)
	if err != nil {
		return nil, err
	}
	for i := range events {
		// legacy[i] is the pre-upgrade key of the same event; it is only read,
		// never written, so same-second identical requests stay separate.
		if legacy[i] != "" {
			var one int
			err := tx.QueryRowContext(ctx,
				"SELECT 1 FROM waf_seen_events WHERE event_hash = ?", legacy[i]).Scan(&one)
			if err == nil {
				continue // ingested before the key format changed
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return nil, err
			}
		}
		res, err := seen.ExecContext(ctx, keys[i])
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue // already ingested: drop the replay
		}
		e := events[i]
		var quarantine bool
		if e.RouteBinding != nil {
			ok, err := ownership.Accept(ctx, tx, e.RouteID.Int64, *e.RouteBinding, e.RouteHost, e.RoutePath, e.TS)
			if err != nil {
				return nil, err
			}
			quarantine = !ok
		} else if e.NodeID.Valid {
			quarantine = history[e.NodeID.Int64].Released(e.RouteHost, e.RoutePath, e.TS)
		}
		if quarantine {
			e.URI = accesslog.RedactURI(e.URI)
			e.RouteID = sql.NullInt64{}
			if err := accesslog.Quarantine(ctx, tx, "waf", e.NodeID.Int64, keys[i], e.Host, e); err != nil {
				return nil, err
			}
			continue
		}
		if _, err := ins.ExecContext(ctx, e.insertArgs()...); err != nil {
			return nil, err
		}
		inserted[i] = true
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return inserted, nil
}

// Prune trims the reporting node and the separate pre-00183 pool for the
// same route. No new node batch will ever report a NULL source.
func (s *Store) Prune(ctx context.Context, nodeID, routeID sql.NullInt64) error {
	db := s.db()
	if db == nil {
		return nil
	}
	if nodeID.Valid {
		if err := prunePool(ctx, db, nodeID, routeID); err != nil {
			return err
		}
	}
	return prunePool(ctx, db, sql.NullInt64{}, routeID)
}

// A cutoff by insert ID leaves concurrent inserts alone.
func prunePool(ctx context.Context, db *sql.DB, nodeID, routeID sql.NullInt64) error {
	scope := "node_id IS NULL"
	var args []any
	if nodeID.Valid {
		scope = "node_id = ?"
		args = append(args, nodeID.Int64)
	}
	keep := maxUnattributed
	if routeID.Valid {
		scope += " AND route_id = ?"
		args = append(args, routeID.Int64)
		keep = maxPerRoute
	} else {
		scope += " AND route_id IS NULL"
	}
	args = append(args, args...)
	_, err := db.ExecContext(ctx, `DELETE FROM waf_events WHERE `+scope+`
		AND id < (SELECT id FROM (
			SELECT id FROM waf_events WHERE `+scope+`
			ORDER BY id DESC LIMIT 1 OFFSET ?
		) cutoff)`, append(args, keep-1)...)
	return err
}

// PruneOrphans covers routes that no longer receive events. Former placements
// share one cap per route so rotating nodes cannot grow history indefinitely.
// Pre-00183 rows keep a separate cap. For unmatched events, only a missing
// source node makes the event an orphan.
func (s *Store) PruneOrphans(ctx context.Context) error {
	db := s.db()
	if db == nil {
		return nil
	}
	_, err := db.ExecContext(ctx, `DELETE FROM waf_events WHERE id IN (
		SELECT id FROM (
			SELECT e.id, e.route_id,
			       ROW_NUMBER() OVER (
			           PARTITION BY e.route_id, (e.node_id IS NULL) ORDER BY e.id DESC
			       ) AS position_in_route
			  FROM waf_events e
			  LEFT JOIN caddy_nodes n ON n.id = e.node_id
			  LEFT JOIN route_node_assignments a ON a.route_id = e.route_id AND a.node_id = e.node_id
			  LEFT JOIN routes r ON r.id = e.route_id
			       AND (r.caddy_node_id = e.node_id OR a.node_id IS NOT NULL)
			       AND r.status IN ('pending_dns','dns_ok','active','pending_ssl')
			       AND r.domain_verified = 1
			 WHERE n.id IS NULL OR (e.route_id IS NOT NULL AND r.id IS NULL)
		) ranked
		WHERE position_in_route > CASE WHEN route_id IS NULL THEN ? ELSE ? END
	)`, maxUnattributed, maxPerRoute)
	return err
}

// PruneSeen caps the dedup ledger to its keep newest rows so waf_seen_events
// stays bounded regardless of traffic. keep must comfortably exceed the visible
// event count (maxPerRoute per route) or a replay could re-show a still-visible
// event. The double-nested subquery is required: MySQL rejects both a self-
// referencing DELETE target and LIMIT directly inside IN. Best-effort; the
// ingest path throttles how often it runs.
func (s *Store) PruneSeen(ctx context.Context, keep int) error {
	db := s.db()
	if db == nil || keep <= 0 {
		return nil
	}
	_, err := db.ExecContext(ctx,
		`DELETE FROM waf_seen_events
		 WHERE event_hash NOT IN (
		     SELECT event_hash FROM (
		         SELECT event_hash FROM waf_seen_events
		         ORDER BY first_seen DESC, event_hash DESC
		         LIMIT ?
		     ) sub
		 )`, keep)
	return err
}

// Recent returns the last n events for a route, newest first.
// Pass routeID=0 to query across all routes.
func (s *Store) Recent(ctx context.Context, routeID int64, n int) ([]Event, error) {
	db := s.db()
	if db == nil {
		return nil, nil
	}
	if n <= 0 {
		n = 100
	} else if n > maxPerRoute {
		n = maxPerRoute
	}
	var (
		q    string
		args []any
	)
	if routeID > 0 {
		q = `SELECT id,node_id,route_id,ts,severity,rule_id,action,remote_ip,host,uri,message,created_at,
		            acknowledged_at,acknowledged_by
		     FROM waf_events WHERE route_id = ? ORDER BY ts DESC, id DESC LIMIT ?`
		args = []any{routeID, n}
	} else {
		q = `SELECT id,node_id,route_id,ts,severity,rule_id,action,remote_ip,host,uri,message,created_at,
		            acknowledged_at,acknowledged_by
		     FROM waf_events ORDER BY ts DESC, id DESC LIMIT ?`
		args = []any{n}
	}
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEvents(rows)
}

// Filter constrains a Filtered query. Zero values are ignored.
type Filter struct {
	RouteID  int64
	Severity string
	Action   string
	RuleID   string
	Host     string
	RemoteIP string
	From     time.Time
	To       time.Time
	Limit    int
	Offset   int // pagination offset; 0 = first page
	// Scoped limits the result to routes owned by ClientIDs; none matches nothing.
	Scoped    bool
	ClientIDs []int64
}

// MaxExportRows is the hard cap for Filtered when Limit exceeds maxPerRoute.
const MaxExportRows = 50_000

// wafFilterWhere builds the shared WHERE clause (" WHERE ..." or "") and its
// args from f, so Filtered and CountFiltered stay in sync.
func wafFilterWhere(f Filter) (string, []any) {
	var conds []string
	var args []any

	if f.Scoped {
		if len(f.ClientIDs) == 0 {
			conds = append(conds, "1 = 0")
		} else {
			conds = append(conds, "route_id IN (SELECT sr.id FROM routes sr JOIN services ss ON ss.id = sr.service_id WHERE ss.client_id IN (?"+
				strings.Repeat(",?", len(f.ClientIDs)-1)+"))")
			for _, id := range f.ClientIDs {
				args = append(args, id)
			}
		}
	}
	if f.RouteID > 0 {
		conds = append(conds, "route_id = ?")
		args = append(args, f.RouteID)
	}
	if f.Severity != "" {
		s := f.Severity
		if len(s) > 16 {
			s = s[:16]
		}
		conds = append(conds, "severity = ?")
		args = append(args, s)
	}
	if f.Action != "" {
		a := f.Action
		if len(a) > 16 {
			a = a[:16]
		}
		conds = append(conds, "action = ?")
		args = append(args, a)
	}
	if f.RuleID != "" {
		rid := f.RuleID
		if len(rid) > 128 {
			rid = rid[:128]
		}
		// Escape SQL LIKE special chars so _ is literal, not single-char wildcard.
		rid = strings.ReplaceAll(rid, `\`, `\\`)
		rid = strings.ReplaceAll(rid, "_", `\_`)
		if !strings.Contains(rid, "%") {
			rid = "%" + rid + "%"
		}
		conds = append(conds, "rule_id LIKE ? "+store.LikeEscapeBackslash())
		args = append(args, rid)
	}
	if f.Host != "" {
		h := f.Host
		if len(h) > 255 {
			h = h[:255]
		}
		conds = append(conds, "host = ?")
		args = append(args, h)
	}
	if f.RemoteIP != "" {
		ip := f.RemoteIP
		if len(ip) > 64 {
			ip = ip[:64]
		}
		conds = append(conds, "remote_ip = ?")
		args = append(args, ip)
	}
	if !f.From.IsZero() {
		conds = append(conds, "ts >= ?")
		args = append(args, f.From)
	}
	if !f.To.IsZero() {
		conds = append(conds, "ts <= ?")
		args = append(args, f.To)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// Filtered returns events matching f, newest first, honoring Limit and Offset.
func (s *Store) Filtered(ctx context.Context, f Filter) ([]Event, error) {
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
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	where, args := wafFilterWhere(f)
	//nolint:gosec // where holds only fixed fragments; values are bound
	q := `SELECT id,node_id,route_id,ts,severity,rule_id,action,remote_ip,host,uri,message,created_at,
	             acknowledged_at,acknowledged_by
	      FROM waf_events` + where + ` ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)

	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEvents(rows)
}

// CountFiltered returns the total number of events matching f (ignoring
// Limit/Offset), used to drive pagination.
func (s *Store) CountFiltered(ctx context.Context, f Filter) (int, error) {
	db := s.db()
	if db == nil {
		return 0, nil
	}
	where, args := wafFilterWhere(f)
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM waf_events`+where, args...).Scan(&n)
	return n, err
}

// errNegativeRouteID: only an explicit 0 may select an unconstrained delete.
var errNegativeRouteID = errors.New("wafevents: negative route id")

// DeleteAll purges WAF events. routeID > 0 constrains the delete to one route
// (scoped-admin safety); routeID == 0 clears every event; a negative ID is an
// error. Returns rows removed.
func (s *Store) DeleteAll(ctx context.Context, routeID int64) (int64, error) {
	db := s.db()
	if db == nil {
		return 0, nil
	}
	if routeID < 0 {
		return 0, errNegativeRouteID
	}
	var (
		res sql.Result
		err error
	)
	if routeID > 0 {
		res, err = db.ExecContext(ctx, `DELETE FROM waf_events WHERE route_id = ?`, routeID)
	} else {
		res, err = db.ExecContext(ctx, `DELETE FROM waf_events`)
	}
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func scanEvents(rows *sql.Rows) ([]Event, error) {
	var out []Event
	for rows.Next() {
		var e Event
		if err := rows.Scan(
			&e.ID, &e.NodeID, &e.RouteID, &e.TS,
			&e.Severity, &e.RuleID, &e.Action,
			&e.RemoteIP, &e.Host, &e.URI, &e.Message, &e.CreatedAt,
			&e.AcknowledgedAt, &e.AcknowledgedBy,
		); err == nil {
			out = append(out, e)
		}
	}
	return out, rows.Err()
}

// SuppressRule inserts a new suppression record and returns its ID.
func (s *Store) SuppressRule(ctx context.Context, sup Suppression) (int64, error) {
	if s.db == nil {
		return 0, nil
	}
	db := s.db()
	if db == nil {
		return 0, nil
	}
	res, err := db.ExecContext(ctx,
		`INSERT INTO waf_rule_suppressions (rule_id, route_id, reason, created_by, expires_at)
		 VALUES (?, ?, ?, ?, ?)`,
		sup.RuleID, sup.RouteID, sup.Reason, sup.CreatedBy, sup.ExpiresAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListSuppressions returns active suppressions, optionally filtered by route.
// Pass routeIDs=nil to include all suppressions visible to a super_admin.
// For scoped admins pass the list of accessible route IDs; global suppressions
// (route_id IS NULL) are excluded in that case.
func (s *Store) ListSuppressions(ctx context.Context, routeIDs []int64) ([]Suppression, error) {
	if s.db == nil {
		return nil, nil
	}
	db := s.db()
	if db == nil {
		return nil, nil
	}
	var q string
	var args []any
	if routeIDs == nil {
		// All suppressions (super_admin view).
		q = `SELECT id, rule_id, route_id, reason, created_by, created_at, expires_at
		     FROM waf_rule_suppressions
		     WHERE expires_at IS NULL OR expires_at > NOW()
		     ORDER BY id DESC`
	} else if len(routeIDs) == 0 {
		return nil, nil
	} else {
		// Scoped view: only per-route suppressions for accessible routes.
		placeholders := strings.Repeat("?,", len(routeIDs))
		placeholders = placeholders[:len(placeholders)-1]
		q = `SELECT id, rule_id, route_id, reason, created_by, created_at, expires_at
		     FROM waf_rule_suppressions
		     WHERE route_id IN (` + placeholders + `)
		       AND (expires_at IS NULL OR expires_at > NOW())
		     ORDER BY id DESC`
		for _, id := range routeIDs {
			args = append(args, id)
		}
	}
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Suppression
	for rows.Next() {
		var sup Suppression
		if err := rows.Scan(&sup.ID, &sup.RuleID, &sup.RouteID, &sup.Reason,
			&sup.CreatedBy, &sup.CreatedAt, &sup.ExpiresAt); err != nil {
			// A partial set would silently re-enable rules on the node build.
			return nil, err
		}
		out = append(out, sup)
	}
	return out, rows.Err()
}

// DeleteSuppression removes a suppression by ID and reports whether a row
// was removed. ownerRouteID > 0 constrains the delete to that route (scoped
// admin and per-route API safety): a global suppression (route_id IS NULL)
// or another route's row then never matches.
func (s *Store) DeleteSuppression(ctx context.Context, id int64, ownerRouteID int64) (bool, error) {
	if s.db == nil {
		return false, nil
	}
	db := s.db()
	if db == nil {
		return false, nil
	}
	if ownerRouteID < 0 {
		return false, errNegativeRouteID
	}
	var (
		res sql.Result
		err error
	)
	if ownerRouteID > 0 {
		res, err = db.ExecContext(ctx,
			`DELETE FROM waf_rule_suppressions WHERE id = ? AND route_id = ?`, id, ownerRouteID)
	} else {
		res, err = db.ExecContext(ctx, `DELETE FROM waf_rule_suppressions WHERE id = ?`, id)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// AckEvent marks one event as acknowledged by userID.
func (s *Store) AckEvent(ctx context.Context, eventID, userID int64) error {
	if s.db == nil {
		return nil
	}
	db := s.db()
	if db == nil {
		return nil
	}
	_, err := db.ExecContext(ctx,
		`UPDATE waf_events SET acknowledged_at = NOW(), acknowledged_by = ?
		 WHERE id = ? AND acknowledged_at IS NULL`,
		userID, eventID,
	)
	return err
}

// ActiveSuppressedKeys returns (ruleID, routeID-or-0) pairs for all currently
// active suppressions, used to mark events in memory after a query.
func (s *Store) ActiveSuppressedKeys(ctx context.Context) (map[suppressKey]struct{}, error) {
	if s.db == nil {
		return nil, nil
	}
	db := s.db()
	if db == nil {
		return nil, nil
	}
	rows, err := db.QueryContext(ctx,
		`SELECT rule_id, COALESCE(route_id,0)
		 FROM waf_rule_suppressions
		 WHERE expires_at IS NULL OR expires_at > NOW()`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[suppressKey]struct{})
	for rows.Next() {
		var k suppressKey
		if err := rows.Scan(&k.RuleID, &k.RouteID); err == nil {
			out[k] = struct{}{}
		}
	}
	return out, rows.Err()
}

type suppressKey struct {
	RuleID  string
	RouteID int64
}

// RuleCovers reports whether a suppression's rule_id (a single ID or an
// inclusive "lo-hi" range, as the node build renders into SecRuleRemoveById)
// covers an event's rule ID.
func RuleCovers(supRule, eventRule string) bool {
	supRule, eventRule = strings.TrimSpace(supRule), strings.TrimSpace(eventRule)
	if supRule == eventRule {
		return eventRule != ""
	}
	lo, hi, isRange := strings.Cut(supRule, "-")
	if !isRange {
		return false
	}
	l, err1 := strconv.ParseUint(lo, 10, 64)
	h, err2 := strconv.ParseUint(hi, 10, 64)
	id, err3 := strconv.ParseUint(eventRule, 10, 64)
	return err1 == nil && err2 == nil && err3 == nil && l <= id && id <= h
}

// Covers reports whether sup applies to ev: same rule (or a range holding it)
// and either global or scoped to the event's route.
func Covers(sup Suppression, ev Event) bool {
	if sup.RouteID.Valid && (!ev.RouteID.Valid || ev.RouteID.Int64 != sup.RouteID.Int64) {
		return false
	}
	return RuleCovers(sup.RuleID, ev.RuleID)
}

// MarkSuppressed annotates each event with Suppressed=true when an active
// suppression matches (global or route-specific, exact ID or ID range).
func MarkSuppressed(events []Event, keys map[suppressKey]struct{}) {
	if len(keys) == 0 {
		return
	}
	var ranges []suppressKey
	for k := range keys {
		if strings.Contains(k.RuleID, "-") {
			ranges = append(ranges, k)
		}
	}
	for i := range events {
		rID := int64(0)
		if events[i].RouteID.Valid {
			rID = events[i].RouteID.Int64
		}
		// Global suppression (route_id=0) or route-specific.
		_, global := keys[suppressKey{RuleID: events[i].RuleID, RouteID: 0}]
		_, scoped := keys[suppressKey{RuleID: events[i].RuleID, RouteID: rID}]
		if global || scoped {
			events[i].Suppressed = true
			continue
		}
		for _, k := range ranges {
			if (k.RouteID == 0 || k.RouteID == rID) && RuleCovers(k.RuleID, events[i].RuleID) {
				events[i].Suppressed = true
				break
			}
		}
	}
}

// FilteredWithSuppressions runs Filtered and annotates events with suppression state.
func (s *Store) FilteredWithSuppressions(ctx context.Context, f Filter) ([]Event, map[suppressKey]struct{}, error) {
	events, err := s.Filtered(ctx, f)
	if err != nil {
		return nil, nil, err
	}
	keys, err := s.ActiveSuppressedKeys(ctx)
	if err != nil {
		return events, nil, err
	}
	MarkSuppressed(events, keys)
	return events, keys, nil
}
