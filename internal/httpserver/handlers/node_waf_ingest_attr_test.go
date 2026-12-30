package handlers

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/host-yt/caddy-proxy-manager/internal/accesslog"
	"github.com/host-yt/caddy-proxy-manager/internal/wafevents"
)

// insertWAFAttrFixture creates a node (with a known agent token) plus two routes
// on it sharing a domain: a bare route and a /api path-prefixed route.
func insertWAFAttrFixture(t *testing.T, db *sql.DB) (nodeID int64, token, domain string, bareID, apiID int64, cleanup func()) {
	t.Helper()
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, "SET FOREIGN_KEY_CHECKS=0"); err != nil {
		t.Fatalf("disable FK checks: %v", err)
	}
	tag := fmt.Sprintf("wafattr_%d", time.Now().UnixNano())
	token = tag + "-token"
	domain = tag + ".example"

	res, err := db.ExecContext(ctx,
		`INSERT INTO caddy_nodes (name, api_url, node_group_id, agent_token_hash)
		 VALUES (?, 'http://10.0.0.9:2019', 9999, SHA2(?,256))`, tag, token)
	if err != nil {
		t.Fatalf("insert node: %v", err)
	}
	nodeID, _ = res.LastInsertId()

	mkRoute := func(prefix string) int64 {
		r, e := db.ExecContext(ctx,
			`INSERT INTO routes (service_id, caddy_node_id, domain, path_prefix, upstream_port, status, domain_verified, created_at)
			 VALUES (9999, ?, ?, ?, 8080, 'active', 1, '2025-01-01 00:00:00')`, nodeID, domain, prefix)
		if e != nil {
			t.Fatalf("insert route %q: %v", prefix, e)
		}
		id, _ := r.LastInsertId()
		return id
	}
	bareID = mkRoute("")
	apiID = mkRoute("/api")

	cleanup = func() {
		_, _ = db.ExecContext(ctx, "DELETE FROM waf_events WHERE route_id IN (?,?)", bareID, apiID)
		_, _ = db.ExecContext(ctx, "DELETE FROM routes WHERE caddy_node_id = ?", nodeID)
		_, _ = db.ExecContext(ctx, "DELETE FROM caddy_nodes WHERE id = ?", nodeID)
	}
	return nodeID, token, domain, bareID, apiID, cleanup
}

// TestResolveRoute_HostPathAttribution proves server-side route attribution from
// host + path, scoped to the authenticated node (the Codex finding: events were
// inserted with NULL route_id, breaking per-route views and pruning).
func TestResolveRoute_HostPathAttribution(t *testing.T) {
	db := openTestDBHandlers(t)
	defer db.Close()
	ctx := context.Background()

	nodeID, _, domain, bareID, apiID, cleanup := insertWAFAttrFixture(t, db)
	defer cleanup()

	h := &NodeWAFIngestHandler{DB: func() *sql.DB { return db }, Logger: slog.Default()}

	cases := []struct {
		host, uri string
		want      int64
	}{
		{domain, "/foo", bareID},                            // bare domain
		{domain, "/api/x?q=1", apiID},                       // longest path prefix wins
		{strings.ToUpper(domain) + ":443", "/api/y", apiID}, // case-insensitive + :port
		{"nope-" + domain, "/api", 0},                       // unknown host -> 0
		{"", "/api", 0},                                     // no host -> 0
	}
	for _, c := range cases {
		if got := h.resolveRoute(ctx, nodeID, c.host, c.uri); got != c.want {
			t.Errorf("resolveRoute(%q,%q)=%d want %d", c.host, c.uri, got, c.want)
		}
	}
	// A node must never attribute to another node's route.
	if got := h.resolveRoute(ctx, nodeID+99999, domain, "/foo"); got != 0 {
		t.Errorf("cross-node resolve leaked: got %d want 0", got)
	}
}

// TestWAFIngest_RowGetsRouteID is the end-to-end proof Codex asked for: a Coraza-
// derived event POSTed by the node lands in waf_events with a non-NULL route_id.
func TestWAFIngest_RowGetsRouteID(t *testing.T) {
	db := openTestDBHandlers(t)
	defer db.Close()
	ctx := context.Background()

	nodeID, token, domain, _, apiID, cleanup := insertWAFAttrFixture(t, db)
	defer cleanup()
	_ = nodeID

	h := &NodeWAFIngestHandler{
		DB:        func() *sql.DB { return db },
		WAFEvents: wafevents.New(func() *sql.DB { return db }),
		Logger:    slog.Default(),
	}
	body := `{"events":[{"ts":"2026-06-28T13:54:06Z","severity":"critical","rule_id":"942100",` +
		`"action":"detected","remote_ip":"85.222.65.102","host":"` + domain + `","uri":"/api/z","message":"SQLi"}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/node/waf/events", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.Ingest(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("ingest: got %d body=%s", rr.Code, rr.Body.String())
	}

	var routeID sql.NullInt64
	if err := db.QueryRowContext(ctx,
		`SELECT route_id FROM waf_events WHERE host = ? ORDER BY id DESC LIMIT 1`, domain).Scan(&routeID); err != nil {
		t.Fatalf("select waf_event: %v", err)
	}
	if !routeID.Valid || routeID.Int64 != apiID {
		t.Errorf("waf_event route_id = %v (valid=%v) want %d - event not attributed to its route",
			routeID.Int64, routeID.Valid, apiID)
	}
}

// Attribution must follow the proxy matcher: plain prefixes match raw (/api*),
// stripped external prefixes only on a segment boundary.
func TestWAFRouteIndexResolveBoundary(t *testing.T) {
	idx := wafRouteIndex{"h.test": {
		{id: 2, prefix: "/tok", boundary: true},
		{id: 3, prefix: "/api"},
		{id: 1, prefix: "/"},
	}}
	for uri, want := range map[string]int64{
		"/tok": 2, "/tok/x?a=1": 2, "/tokX": 1,
		"/api": 3, "/api2": 3, "/other": 1,
	} {
		if got := idx.resolve("H.test:443", uri); got != want {
			t.Errorf("resolve(%q)=%d want %d", uri, got, want)
		}
	}
}

// Subdomains served through a "*.zone" alias belong to that route, but an
// exact host route still wins, as in Caddy.
func TestWAFRouteIndexResolveWildcard(t *testing.T) {
	idx := wafRouteIndex{
		"*.shop.example":    {{id: 44, prefix: ""}},
		"demo.shop.example": {{id: 45, prefix: "/api"}},
	}
	for host, want := range map[string]int64{
		"x.shop.example": 44, "demo.shop.example": 44, "a.b.shop.example": 0, "shop.example": 0,
	} {
		if got := idx.resolve(host, "/"); got != want {
			t.Errorf("resolve(%q)=%d want %d", host, got, want)
		}
	}
	if got := idx.resolve("demo.shop.example", "/api/x"); got != 45 {
		t.Errorf("exact host route lost to wildcard: %d", got)
	}
}

func wildcardTelemetryDB(t *testing.T) *sql.DB {
	t.Helper()
	db := mtlsTLSEditDB(t)
	packageExec(t, db, "UPDATE routes SET aliases_verified='*.example', created_at='2020-01-01 00:00:00' WHERE id=7")
	packageExec(t, db, "UPDATE telemetry_host_cutoffs SET released_at='2020-01-01' WHERE host='*.example'")
	packageExec(t, db, "INSERT INTO users (id,email,password_hash,role) VALUES (2,'other@example.org','x','client')")
	packageExec(t, db, "INSERT INTO clients (id,user_id,display_name) VALUES (2,2,'other')")
	packageExec(t, db, `INSERT INTO services (id,client_id,name,backend_ip,allowed_port_start,allowed_port_end,plan_id,node_group_id)
		VALUES (2,2,'other','10.9.9.8',10000,20000,1,1)`)
	return db
}

func checkTelemetryAttribution(t *testing.T, db *sql.DB) func(int64, string, string, int) {
	t.Helper()
	dbf := func() *sql.DB { return db }
	packageExec(t, db, "UPDATE caddy_nodes SET agent_token_hash=SHA2('test',256) WHERE id=1")
	logs := &accesslog.IngestHandler{
		Store: accesslog.New(dbf, 100), Broker: accesslog.NewBroker(), Logger: slog.Default(),
		ResolveRoutes: func(ctx context.Context, nodeID int64) (accesslog.NodeRouteIndex, error) {
			return accesslog.LoadNodeRouteIndex(ctx, db, nodeID, "")
		},
		AuthNode: func(context.Context, string) (int64, bool) { return 1, true },
	}
	waf := &NodeWAFIngestHandler{DB: dbf, WAFEvents: wafevents.New(dbf), Logger: slog.Default()}
	post := func(handler http.HandlerFunc, body string, status int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer test")
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != status {
			t.Fatalf("ingest status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	return func(ts int64, host, uri string, want int) {
		t.Helper()
		post(logs.ServeHTTP, fmt.Sprintf(`{"ts":%d,"request":{"host":%q,"uri":%q}}`, ts, host, uri), http.StatusNoContent)
		post(waf.Ingest, fmt.Sprintf(`{"events":[{"ts":%q,"severity":"high","action":"blocked","rule_id":"1","host":%q,"uri":%q}]}`,
			time.Unix(ts, 0).UTC().Format(time.RFC3339), host, uri), http.StatusOK)
		for _, table := range []string{"host_access_log", "waf_events"} {
			var got int
			if err := db.QueryRow("SELECT COALESCE(MAX(route_id),0) FROM "+table+" WHERE uri=?", uri).Scan(&got); err != nil || got != want {
				t.Fatalf("%s %s%s route=%d want=%d err=%v", table, host, uri, got, want, err)
			}
		}
	}
}

func TestTelemetryQuarantineAcrossUpgrade(t *testing.T) {
	db := mtlsTLSEditDB(t)
	packageExec(t, db, "UPDATE routes SET created_at='2020-01-01', telemetry_since='2024-01-01' WHERE id=7")
	check := checkTelemetryAttribution(t, db)
	for range 2 {
		check(1704067199, "locked.example", "/auth/reset?token=hidden", 0)
		check(1704067200, "locked.example", "/cutoff", 0)
		check(1704067201, "locked.example", "/fresh", 7)
	}
	for _, kind := range []string{"access", "waf"} {
		var n, redacted, cutoff int
		err := db.QueryRow(`SELECT COUNT(*), SUM(payload LIKE '%/auth/reset%' AND payload NOT LIKE '%hidden%'),
			SUM(payload LIKE '%/cutoff%') FROM telemetry_quarantine
			WHERE node_id=1 AND host='locked.example' AND kind=? AND length(source_hash)=64`, kind).Scan(&n, &redacted, &cutoff)
		if err != nil || n != 2 || redacted != 1 || cutoff != 1 {
			t.Fatalf("%s quarantined=%d redacted=%d cutoff=%d err=%v", kind, n, redacted, cutoff, err)
		}
	}
	var requests, logs, events int
	err := db.QueryRow(`SELECT (SELECT SUM(requests) FROM log_rollups),
		(SELECT COUNT(*) FROM host_access_log), (SELECT COUNT(*) FROM waf_events)`).Scan(&requests, &logs, &events)
	if err != nil || requests != 1 || logs != 1 || events != 1 {
		t.Fatalf("requests=%d logs=%d events=%d err=%v", requests, logs, events, err)
	}
}

func TestDelayedTelemetryAfterWildcardFallback(t *testing.T) {
	db := wildcardTelemetryDB(t)
	check := checkTelemetryAttribution(t, db)
	packageExec(t, db, `INSERT INTO routes (id,service_id,caddy_node_id,domain,path_prefix,aliases_verified,upstream_port,status,
		domain_verified,upstream_external,strip_path_prefix,created_at,expires_at) VALUES
		(8,2,1,'exact.example','/old','other.example, Alias.example',10002,'active',1,1,1,'2021-01-01','2023-12-31'),
		(9,2,1,'exact.example','/old/2',NULL,10003,'active',1,1,1,'2021-01-01','2099-01-01')`)
	packageExec(t, db, "UPDATE routes SET aliases_verified=NULL WHERE id=8")
	svc := editFormHandlers(t, db).Routes
	svc.DeleteExpired(t.Context())
	packageExec(t, db, "UPDATE telemetry_host_cutoffs SET released_at='2024-01-01 00:00:00' WHERE host <> '*.example'")
	check(1704067199, "EXACT.example.:443", "/old/x", 0)
	check(1704067200, "alias.example", "/old?q=1", 0)
	check(1704067199, "sibling.example", "/old/y", 7)
	check(1704067199, "exact.example", "/old/2/queued", 9)
	check(1704067199, "exact.example", "/oldX", 7)
	check(1704067199, "exact.example", "/unrelated", 7)
	packageExec(t, db, "UPDATE routes SET aliases_verified='extra.example' WHERE id=9")
	check(1704067201, "extra.example", "/old/2/before-proof", 0)
	check(1704067201, "extra.example", "/old/2X", 7)
	check(1704067201, "exact.example", "/old/2/primary", 9)
	packageExec(t, db, "UPDATE routes SET expires_at='2024-01-02' WHERE id=9")
	svc.DeleteExpired(t.Context())
	check(1704067201, "exact.example", "/old/2/stale", 0)
	check(1704067201, "exact.example", "/old/new", 7)
}

func TestDelayedTelemetryAfterServiceResume(t *testing.T) {
	db := wildcardTelemetryDB(t)
	check := checkTelemetryAttribution(t, db)
	packageExec(t, db, `INSERT INTO routes (id,service_id,caddy_node_id,domain,upstream_port,status,domain_verified,created_at)
		VALUES (8,2,1,'exact.example',10002,'active',1,'2021-01-01'),
		       (9,2,1,'pending.example',10003,'pending_dns',1,'2021-01-01')`)
	svc := editFormHandlers(t, db).Routes
	if err := svc.SuspendService(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	// Put the suspension in the past so queued events fall strictly between
	// suspension and resumption without depending on the wall clock ticking.
	packageExec(t, db, "UPDATE telemetry_host_cutoffs SET released_at='2024-01-01' WHERE host <> '*.example'")
	check(1704067199, "exact.example", "/before", 0)
	check(1704067201, "exact.example", "/during", 7)
	check(1704067201, "pending.example", "/during-recheck", 7)
	if err := svc.ResumeService(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	check(1704067202, "exact.example", "/delayed", 0)
	check(1704067202, "pending.example", "/delayed-recheck", 0)
	packageExec(t, db, "UPDATE routes SET telemetry_since='2024-01-02' WHERE service_id=2")
	check(1704153600, "exact.example", "/ambiguous", 0)
	check(1704153601, "exact.example", "/resumed", 8)
}

func TestQueuedTelemetryAcrossAliasApproval(t *testing.T) {
	db := mtlsTLSEditDB(t)
	check := checkTelemetryAttribution(t, db)
	packageExec(t, db, `UPDATE routes SET created_at='2020-01-01', aliases='kept.example,new.example',
		aliases_verified='Kept.example' WHERE id=7`)
	packageExec(t, db, "UPDATE telemetry_host_cutoffs SET released_at='2020-01-01'")
	form := baseEditForm()
	form.Set("aliases", "new.example,kept.example")
	if loc := postHostEdit(t, db, form); strings.Contains(loc, "err=") {
		t.Fatalf("alias approval failed: %s", loc)
	}
	check(1704067201, "locked.example", "/primary", 7)
	check(1704067201, "kept.example", "/existing", 7)
	check(1704067201, "new.example", "/before-proof", 0)
	packageExec(t, db, "UPDATE telemetry_host_cutoffs SET released_at='2024-01-02' WHERE host='new.example'")
	check(1704153601, "new.example", "/after-proof", 7)
	var requests int
	if err := db.QueryRow("SELECT SUM(requests) FROM log_rollups WHERE route_id=7").Scan(&requests); err != nil || requests != 3 {
		t.Fatalf("requests=%d want 3, err=%v", requests, err)
	}
	packageExec(t, db, "UPDATE routes SET aliases_verified='kept.example,*.example' WHERE id=7")
	check(1704153602, "sibling.example", "/before-wildcard", 0)
	check(1704153602, "locked.example", "/exact-unaffected", 7)
}

func TestWAFIngestBoundsFutureTimestamp(t *testing.T) {
	db := mtlsTLSEditDB(t)
	if _, err := db.Exec("UPDATE caddy_nodes SET agent_token_hash = SHA2('test', 256) WHERE id = 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET aliases_verified = '*.example' WHERE id = 7"); err != nil {
		t.Fatal(err)
	}
	dbf := func() *sql.DB { return db }
	h := &NodeWAFIngestHandler{
		DB: dbf, WAFEvents: wafevents.New(dbf), Logger: slog.Default(), PanelHost: "Panel.example",
	}
	body := `{"events":[
		{"ts":"2099-01-01T00:00:00Z","severity":"high","action":"blocked","rule_id":"1","host":"locked.example","node_id":2},
		{"ts":"2099-01-02T00:00:00Z","severity":"high","action":"blocked","rule_id":"1","host":"locked.example","node_id":2},
		{"ts":"2099-01-01T00:00:00Z","severity":"high","action":"blocked","rule_id":"2","host":"panel.example:443","route_id":7,"uri":"/auth/reset?token=dummy","tx_id":"a"},
		{"ts":"2000-01-01T00:00:00Z","severity":"high","action":"blocked","rule_id":"4","host":"locked.example"},
		{"ts":"0001-01-01T00:00:00Z","severity":"high","action":"blocked","rule_id":"3","host":"locked.example"}
	]}`
	post := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/node/waf/events", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer test")
		rr := httptest.NewRecorder()
		h.Ingest(rr, req)
		return rr
	}
	setMTLSSQLHook(t, func(_ func(string) error, query string) error {
		if strings.Contains(query, "route_node_assignments") {
			return sql.ErrConnDone
		}
		return nil
	})
	if rr := post(); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("index failure = %d, want 503", rr.Code)
	}
	setMTLSSQLHook(t, nil)
	for _, want := range []string{`{"accepted":3}`, `{"accepted":0}`} {
		rr := post()
		if rr.Code != http.StatusOK || rr.Body.String() != want {
			t.Fatalf("ingest = %d %s, want 200 %s", rr.Code, rr.Body.String(), want)
		}
	}
	events, err := h.WAFEvents.Recent(context.Background(), 0, 10)
	if err != nil || len(events) != 3 {
		t.Fatalf("events = %+v, err = %v", events, err)
	}
	for _, e := range events {
		if !e.NodeID.Valid || e.NodeID.Int64 != 1 || e.TS.After(time.Now()) {
			t.Errorf("unexpected source or timestamp: %+v", e)
		}
		if e.RuleID == "2" {
			if e.RouteID.Valid || e.URI != "/auth/reset" {
				t.Errorf("panel event = %+v", e)
			}
		} else if !e.RouteID.Valid || e.RouteID.Int64 != 7 {
			t.Errorf("route event = %+v", e)
		}
	}
}

func TestWAFIngestReleasedMatchers(t *testing.T) {
	db := mtlsTLSEditDB(t)
	packageExec(t, db, "UPDATE caddy_nodes SET agent_token_hash=SHA2('test',256) WHERE id=1")
	packageExec(t, db, "UPDATE routes SET aliases_verified='*.gone.example' WHERE id=7")
	packageExec(t, db, "DELETE FROM routes WHERE id=7")
	packageExec(t, db, `INSERT INTO telemetry_node_releases (node_id,host,path_prefix,segment_only,released_at) VALUES
		(1,'moved.example','/api',1,CURRENT_TIMESTAMP),
		(2,'other.example','',0,CURRENT_TIMESTAMP)`)
	packageExec(t, db, "UPDATE telemetry_node_releases SET released_at='2024-01-01 00:00:00'")
	dbf := func() *sql.DB { return db }
	h := &NodeWAFIngestHandler{
		DB: dbf, WAFEvents: wafevents.New(dbf), Logger: slog.Default(), PanelHost: "panel.gone.example",
	}
	const body = `{"events":[
		{"ts":"2023-12-31T23:59:59Z","severity":"high","action":"blocked","rule_id":"1","host":"LOCKED.example.:443","uri":"/auth/reset?token=hidden","route_id":7},
		{"ts":"2024-01-01T00:00:00Z","severity":"high","action":"blocked","rule_id":"2","host":"moved.example","uri":"/api?q=1"},
		{"ts":"2023-12-31T23:59:59Z","severity":"high","action":"blocked","rule_id":"3","host":"one.gone.example","uri":"/before"},
		{"ts":"2024-01-01T00:00:01Z","severity":"high","action":"blocked","rule_id":"4","host":"locked.example","uri":"/after"},
		{"ts":"2023-12-31T23:59:59Z","severity":"high","action":"blocked","rule_id":"5","host":"moved.example","uri":"/apiX"},
		{"ts":"2023-12-31T23:59:59Z","severity":"high","action":"blocked","rule_id":"6","host":"two.one.gone.example","uri":"/"},
		{"ts":"2023-12-31T23:59:59Z","severity":"high","action":"blocked","rule_id":"7","host":"panel.gone.example","uri":"/"},
		{"ts":"2023-12-31T23:59:59Z","severity":"high","action":"blocked","rule_id":"8","host":"other.example","uri":"/"}
	]}`
	post := func(status int, want string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer test")
		rr := httptest.NewRecorder()
		h.Ingest(rr, req)
		if rr.Code != status || (want != "" && rr.Body.String() != want) {
			t.Fatalf("ingest = %d %s, want %d %s", rr.Code, rr.Body.String(), status, want)
		}
	}
	packageExec(t, db, "ALTER TABLE telemetry_quarantine RENAME TO unavailable")
	post(http.StatusServiceUnavailable, "")
	packageExec(t, db, "ALTER TABLE unavailable RENAME TO telemetry_quarantine")
	post(http.StatusOK, `{"accepted":5}`)
	post(http.StatusOK, `{"accepted":0}`)
	var total, valid, unmatched int
	err := db.QueryRow(`SELECT COUNT(*), SUM(kind='waf' AND node_id=1
		AND source_hash IN (SELECT event_hash FROM waf_seen_events)
		AND json_extract(payload,'$.RouteID.Valid')=0 AND payload NOT LIKE '%hidden%'
		AND json_extract(payload,'$.URI') IN ('/auth/reset','/api?q=1','/before')),
		(SELECT COUNT(*) FROM waf_events WHERE route_id IS NULL AND rule_id IN ('4','5','6','7','8'))
		FROM telemetry_quarantine`).Scan(&total, &valid, &unmatched)
	if err != nil || total != 3 || valid != 3 || unmatched != 5 {
		t.Fatalf("quarantined=%d valid=%d unmatched=%d err=%v", total, valid, unmatched, err)
	}
}

func TestWAFGenerationChangesBeforeInsert(t *testing.T) {
	db := mtlsTLSEditDB(t)
	binding := "retired"
	event := wafevents.Event{RouteID: sql.NullInt64{Int64: 7, Valid: true}, RouteBinding: &binding, TS: time.Now().Add(time.Hour)}
	st := wafevents.New(func() *sql.DB { return db })
	packageExec(t, db, "DROP TABLE telemetry_quarantine")
	if _, err := st.InsertBatchIfNew(t.Context(), []wafevents.Event{event}, []string{"test"}, []string{""}); err == nil {
		t.Fatal("acknowledged failed quarantine")
	}
	packageExec(t, db, "CREATE TABLE telemetry_quarantine (kind, node_id, source_hash, host, payload)")
	inserted, err := st.InsertBatchIfNew(t.Context(), []wafevents.Event{event}, []string{"test"}, []string{""})
	if err != nil || inserted[0] {
		t.Fatalf("inserted=%v err=%v", inserted, err)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM telemetry_quarantine").Scan(&n); err != nil || n != 1 {
		t.Fatalf("retry quarantined %d events, err=%v", n, err)
	}
}

func TestWAFIngestPrunesLegacyPools(t *testing.T) {
	// Exercise the batch trim independently of the hourly sweep.
	last := wafSeenLastPrune.Swap(time.Now().Unix())
	defer wafSeenLastPrune.Store(last)
	db := mtlsTLSEditDB(t)
	if _, err := db.Exec("UPDATE caddy_nodes SET agent_token_hash = SHA2('test', 256) WHERE id = 1"); err != nil {
		t.Fatal(err)
	}
	// Before 00183 neither matched nor unmatched rows had a source node.
	if _, err := db.Exec(`WITH RECURSIVE seq(i) AS (
		SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i < 20001
	) INSERT INTO waf_events (route_id, ts)
	  SELECT 7, CURRENT_TIMESTAMP FROM seq WHERE i <= 10001
	  UNION ALL SELECT NULL, CURRENT_TIMESTAMP FROM seq`); err != nil {
		t.Fatal(err)
	}
	dbf := func() *sql.DB { return db }
	h := &NodeWAFIngestHandler{DB: dbf, WAFEvents: wafevents.New(dbf), Logger: slog.Default()}
	body := `{"events":[{"ts":"2099-01-01T00:00:00Z","severity":"high","action":"blocked","rule_id":"1","host":"locked.example"}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/node/waf/events", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test")
	rr := httptest.NewRecorder()
	h.Ingest(rr, req)
	if rr.Code != http.StatusOK || rr.Body.String() != `{"accepted":1}` {
		t.Fatalf("ingest = %d %s", rr.Code, rr.Body.String())
	}
	var matched, unmatched, current int
	if err := db.QueryRow(`SELECT SUM(node_id IS NULL AND route_id = 7),
		SUM(node_id IS NULL AND route_id IS NULL), SUM(node_id = 1 AND route_id = 7)
		FROM waf_events`).Scan(&matched, &unmatched, &current); err != nil {
		t.Fatal(err)
	}
	if matched != 10000 || unmatched != 20000 || current != 1 {
		t.Fatalf("matched legacy = %d, unmatched legacy = %d, current = %d", matched, unmatched, current)
	}
}
