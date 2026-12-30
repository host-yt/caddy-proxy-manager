package accesslog

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	_ "modernc.org/sqlite"
)

// openResolveTestDB builds the minimal schema the node-scoped resolver and the
// ingest handler touch. sqlite keeps the test hermetic (no TEST_DB_DSN).
func openResolveTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	// One conn: each :memory: connection is its own empty DB, and Insert uses a tx.
	db.SetMaxOpenConns(1)
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	stmts := []string{
		`CREATE TABLE telemetry_quarantine (kind TEXT, node_id INTEGER, source_hash TEXT, host TEXT, payload TEXT)`,
		`CREATE TABLE telemetry_host_cutoffs (host TEXT, path_prefix TEXT, segment_only INTEGER, released_at DATETIME NOT NULL)`,
		`CREATE TABLE telemetry_node_releases (node_id INTEGER, host TEXT, path_prefix TEXT, segment_only INTEGER, released_at DATETIME NOT NULL)`,
		`CREATE TABLE routes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			route_binding TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL DEFAULT '2020-01-01 00:00:00', telemetry_since DATETIME,
			caddy_node_id INTEGER,
			domain TEXT NOT NULL,
			path_prefix TEXT, upstream_external INTEGER, strip_path_prefix INTEGER,
			aliases_verified TEXT,
			status TEXT NOT NULL DEFAULT 'active',
			domain_verified INTEGER NOT NULL DEFAULT 1
		)`,
		`CREATE TABLE route_node_assignments (
			route_id INTEGER NOT NULL,
			node_id INTEGER NOT NULL
		)`,
		`CREATE TABLE host_access_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			route_id INTEGER NOT NULL,
			ts DATETIME, method TEXT, uri TEXT, status INTEGER,
			latency_ms INTEGER, remote_ip TEXT, user_agent TEXT,
			bytes_resp INTEGER, bytes_req INTEGER, proto TEXT,
			country TEXT, asn_org TEXT
		)`,
		`CREATE TABLE log_rollups (
			route_id INTEGER NOT NULL, bucket_start DATETIME NOT NULL,
			requests INTEGER, errors_4xx INTEGER, errors_5xx INTEGER,
			latency_sum_ms INTEGER, latency_max_ms INTEGER,
			bytes_resp INTEGER, bytes_req INTEGER,
			PRIMARY KEY (route_id, bucket_start)
		)`,
		`CREATE TABLE access_log_batches (
			batch_hash TEXT NOT NULL PRIMARY KEY,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("schema: %v", err)
		}
	}
	return db
}

func insertRoute(t *testing.T, db *sql.DB, nodeID int64, domain, prefix, aliasesVerified, status string) int64 {
	t.Helper()
	res, err := db.Exec(
		`INSERT INTO routes (caddy_node_id, domain, path_prefix, aliases_verified, status) VALUES (?,?,?,?,?)`,
		nodeID, domain, prefix, aliasesVerified, status)
	if err != nil {
		t.Fatalf("insert route: %v", err)
	}
	id, _ := res.LastInsertId()
	return id
}

// TestNodeRouteIndex_IsolatesNodes proves a node only ever resolves routes it
// serves: node 2 must not be able to attribute a log line to node 1's route.
func TestNodeRouteIndex_IsolatesNodes(t *testing.T) {
	db := openResolveTestDB(t)
	ctx := context.Background()
	victim := insertRoute(t, db, 1, "victim.example", "", "", "active")

	idx, err := LoadNodeRouteIndex(ctx, db, 2, "")
	if err != nil {
		t.Fatalf("load index: %v", err)
	}
	if id, ok := idx.Resolve("victim.example", "/"); ok {
		t.Fatalf("node 2 resolved node 1's route %d (want drop)", id)
	}

	own, err := LoadNodeRouteIndex(ctx, db, 1, "")
	if err != nil {
		t.Fatalf("load index: %v", err)
	}
	if id, ok := own.Resolve("victim.example", "/"); !ok || id != victim {
		t.Fatalf("node 1 resolve = %d,%v want %d,true", id, ok, victim)
	}
}

// TestNodeRouteIndex_LongestPathPrefix proves several routes sharing a domain
// are told apart by path, instead of the old "LIMIT 1" pick.
func TestNodeRouteIndex_LongestPathPrefix(t *testing.T) {
	db := openResolveTestDB(t)
	bare := insertRoute(t, db, 1, "shop.example", "", "", "active")
	api := insertRoute(t, db, 1, "shop.example", "/api", "", "active")
	deep := insertRoute(t, db, 1, "shop.example", "/api/v2", "", "active")

	idx, err := LoadNodeRouteIndex(context.Background(), db, 1, "")
	if err != nil {
		t.Fatalf("load index: %v", err)
	}
	cases := []struct {
		host, uri string
		want      int64
	}{
		{"shop.example", "/", bare},
		{"shop.example", "/img/logo.png", bare},
		{"shop.example", "/api/orders", api},
		{"shop.example", "/api/v2/orders?page=2", deep},
		{"SHOP.example:443", "/api/v2/x", deep},
		{"other.example", "/api", 0},
	}
	for _, c := range cases {
		got, ok := idx.Resolve(c.host, c.uri)
		if c.want == 0 {
			if ok {
				t.Errorf("%s%s resolved to %d, want drop", c.host, c.uri, got)
			}
			continue
		}
		if !ok || got != c.want {
			t.Errorf("%s%s = %d,%v want %d,true", c.host, c.uri, got, ok, c.want)
		}
	}
}

// TestNodeRouteIndex_OnlyServedRoutes: a pending or unverified claim on a host
// is not in the node's Caddy config, so it must not capture lines that a
// served route (here a wildcard, and a shorter prefix) actually handled.
func TestNodeRouteIndex_OnlyServedRoutes(t *testing.T) {
	db := openResolveTestDB(t)
	wild := insertRoute(t, db, 1, "*.zone.example", "", "", "active")
	bare := insertRoute(t, db, 1, "shop.example", "", "", "active")
	pending := insertRoute(t, db, 1, "a.zone.example", "", "", "pending")
	unverified := insertRoute(t, db, 1, "shop.example", "/account", "", "active")
	if _, err := db.Exec(`UPDATE routes SET domain_verified = 0 WHERE id IN (?, ?)`, pending, unverified); err != nil {
		t.Fatal(err)
	}
	idx, err := LoadNodeRouteIndex(context.Background(), db, 1, "")
	if err != nil {
		t.Fatalf("load index: %v", err)
	}
	for _, c := range []struct {
		host, uri string
		want      int64
	}{
		{"a.zone.example", "/reset?token=x", wild},
		{"shop.example", "/account/orders", bare},
	} {
		if got, ok := idx.Resolve(c.host, c.uri); !ok || got != c.want {
			t.Errorf("%s%s = %d,%v want %d,true", c.host, c.uri, got, ok, c.want)
		}
	}
}

// TestNodeRouteIndex_FanoutAndAliases covers active-active fan-out peers and
// proven aliases; unproven aliases never reach a node's host matcher, so they
// must not resolve either.
func TestNodeRouteIndex_FanoutAndAliases(t *testing.T) {
	db := openResolveTestDB(t)
	ctx := context.Background()
	rid := insertRoute(t, db, 1, "ha.example", "", "www.ha.example, cdn.ha.example", "active")
	if _, err := db.Exec(`INSERT INTO route_node_assignments (route_id, node_id) VALUES (?, 2)`, rid); err != nil {
		t.Fatalf("assign: %v", err)
	}
	disabled := insertRoute(t, db, 2, "off.example", "", "", "disabled")
	_ = disabled

	peer, err := LoadNodeRouteIndex(ctx, db, 2, "")
	if err != nil {
		t.Fatalf("load index: %v", err)
	}
	if id, ok := peer.Resolve("ha.example", "/"); !ok || id != rid {
		t.Fatalf("fan-out peer resolve = %d,%v want %d,true", id, ok, rid)
	}
	if id, ok := peer.Resolve("cdn.ha.example", "/"); !ok || id != rid {
		t.Fatalf("verified alias resolve = %d,%v want %d,true", id, ok, rid)
	}
	if _, ok := peer.Resolve("unproven.ha.example", "/"); ok {
		t.Fatal("unproven alias resolved; want drop")
	}
	if _, ok := peer.Resolve("off.example", "/"); ok {
		t.Fatal("disabled route resolved; want drop")
	}
}

// TestIngest_CrossNodePoisoningRejected is the end-to-end regression: an
// authenticated node-agent POSTing a log line for a host served by a different
// node must not create a row on that other node's route.
func TestIngest_CrossNodePoisoningRejected(t *testing.T) {
	db := openResolveTestDB(t)
	victim := insertRoute(t, db, 1, "victim.example", "", "", "active")
	attackerRoute := insertRoute(t, db, 2, "attacker.example", "", "", "active")

	getDB := func() *sql.DB { return db }
	h := &IngestHandler{
		Store:  New(getDB, 100),
		Broker: NewBroker(),
		Logger: slog.Default(),
		ResolveRoutes: func(ctx context.Context, nodeID int64) (NodeRouteIndex, error) {
			return LoadNodeRouteIndex(ctx, db, nodeID, "")
		},
		AuthNode: func(ctx context.Context, token string) (int64, bool) {
			if token == "node2" {
				return 2, true
			}
			return 0, false
		},
	}

	body := `{"ts":1700000000,"status":200,"duration":0.01,"size":10,"request":{"method":"GET","uri":"/","host":"victim.example","client_ip":"1.2.3.4"}}
{"ts":1700000000,"status":200,"duration":0.01,"size":10,"request":{"method":"GET","uri":"/","host":"attacker.example","client_ip":"1.2.3.4"}}`
	req := httptest.NewRequest(http.MethodPost, "/internal/access-log", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer node2")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}

	var victimRows, ownRows int
	if err := db.QueryRow("SELECT COUNT(*) FROM host_access_log WHERE route_id = ?", victim).Scan(&victimRows); err != nil {
		t.Fatalf("count victim: %v", err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM host_access_log WHERE route_id = ?", attackerRoute).Scan(&ownRows); err != nil {
		t.Fatalf("count own: %v", err)
	}
	if victimRows != 0 {
		t.Errorf("node 2 wrote %d rows onto node 1's route; want 0", victimRows)
	}
	if ownRows != 1 {
		t.Errorf("node 2 wrote %d rows onto its own route; want 1", ownRows)
	}
}

func TestIngest_ReleasedMatchersQuarantinedOnReplay(t *testing.T) {
	db := openResolveTestDB(t)
	// Node 1 has lost all its routes. Another node now serves moved.example.
	moved := insertRoute(t, db, 2, "moved.example", "", "", "active")
	if _, err := db.Exec(`INSERT INTO telemetry_node_releases VALUES
		(1,'old.example','',0,'2024-01-01 00:00:00'),
		(1,'moved.example','/api',1,'2024-01-01 00:00:00'),
		(1,'*.gone.example','',0,'2024-01-01 00:00:00'),
		(2,'other.example','',0,'2024-01-01 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	h := &IngestHandler{
		Store:  New(func() *sql.DB { return db }, 100),
		Broker: NewBroker(),
		Logger: slog.Default(),
		ResolveRoutes: func(ctx context.Context, nodeID int64) (NodeRouteIndex, error) {
			return LoadNodeRouteIndex(ctx, db, nodeID, "panel.gone.example")
		},
		AuthNode: func(context.Context, string) (int64, bool) { return 1, true },
	}
	live := h.Broker.Subscribe(moved)
	defer h.Broker.Unsubscribe(moved, live)
	const body = `{"ts":1704067199,"request":{"host":"OLD.example.:443","uri":"/auth/reset?token=hidden"}}
{"ts":1704067200,"request":{"host":"moved.example","uri":"/api?q=1"}}
{"ts":1704067199,"request":{"host":"one.gone.example","uri":"/before"}}
{"ts":1704067201,"request":{"host":"old.example","uri":"/late"}}
{"ts":1704067199,"request":{"host":"moved.example","uri":"/apiX"}}
{"ts":1704067199,"request":{"host":"two.one.gone.example","uri":"/"}}
{"ts":1704067199,"request":{"host":"panel.gone.example","uri":"/"}}
{"ts":1704067199,"request":{"host":"other.example","uri":"/"}}
{"ts":1704067199,"request":{"host":"unknown.example","uri":"/"}}`
	post := func(want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/internal/access-log", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer x")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("status = %d, want %d", rec.Code, want)
		}
	}
	if _, err := db.Exec("ALTER TABLE telemetry_quarantine RENAME TO unavailable"); err != nil {
		t.Fatal(err)
	}
	post(http.StatusServiceUnavailable)
	if _, err := db.Exec("ALTER TABLE unavailable RENAME TO telemetry_quarantine"); err != nil {
		t.Fatal(err)
	}
	post(http.StatusNoContent)
	post(http.StatusNoContent)
	var total, valid, visible int
	err := db.QueryRow(`SELECT COUNT(*), SUM(kind='access' AND node_id=1 AND source_hash IN (SELECT batch_hash FROM access_log_batches)
		AND json_extract(payload,'$.RouteID')=0 AND payload NOT LIKE '%hidden%' AND (
		    (host='old.example' AND json_extract(payload,'$.URI')='/auth/reset') OR
		    (host='moved.example' AND json_extract(payload,'$.URI')='/api?q=1') OR
		    (host='one.gone.example' AND json_extract(payload,'$.URI')='/before'))),
		(SELECT COUNT(*) FROM host_access_log) + (SELECT COUNT(*) FROM log_rollups)
		FROM telemetry_quarantine`).Scan(&total, &valid, &visible)
	if err != nil || total != 3 || valid != 3 || visible != 0 || len(live) != 0 {
		t.Fatalf("quarantine=%d valid=%d visible=%d live=%d err=%v", total, valid, visible, len(live), err)
	}
}

func TestIngest_DropsReusedRouteID(t *testing.T) {
	db := openResolveTestDB(t)
	reused := insertRoute(t, db, 1, "old.example", "", "", "active")
	stable := insertRoute(t, db, 1, "stable.example", "", "", "active")
	if _, err := db.Exec(`UPDATE routes SET route_binding = printf('%032x', id), telemetry_since='2024-01-01 00:00:00'`); err != nil {
		t.Fatal(err)
	}
	idx, err := LoadNodeRouteIndex(context.Background(), db, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := idx.Resolve("old.example", "/"); !ok || id != reused {
		t.Fatalf("old route resolved to %d,%v, want %d,true", id, ok, reused)
	}
	// Reuse the ID after resolution but before the batch is written.
	if _, err := db.Exec(`INSERT OR REPLACE INTO routes (id, caddy_node_id, domain)
		VALUES (?, 1, 'new.example')`, reused); err != nil {
		t.Fatal(err)
	}

	h := &IngestHandler{
		Store:         New(func() *sql.DB { return db }, 100),
		Broker:        NewBroker(),
		Logger:        slog.Default(),
		ResolveRoutes: func(context.Context, int64) (NodeRouteIndex, error) { return idx, nil },
		AuthNode:      func(context.Context, string) (int64, bool) { return 1, true },
	}
	reusedLive := h.Broker.Subscribe(reused)
	defer h.Broker.Unsubscribe(reused, reusedLive)
	stableLive := h.Broker.Subscribe(stable)
	defer h.Broker.Unsubscribe(stable, stableLive)
	body := `{"ts":1704067201,"request":{"host":"old.example","uri":"/"}}
{"ts":1577836799,"request":{"host":"stable.example","uri":"/pre-create"}}
{"ts":1704067199,"request":{"host":"stable.example","uri":"/pre-transfer"}}
{"ts":1704067200,"request":{"host":"stable.example","uri":"/ambiguous"}}
{"ts":1704067201,"request":{"host":"stable.example","uri":"/new"}}
{"ts":1704067201,"request":{"host":"old.example","uri":"/again"}}`
	if _, err := db.Exec("ALTER TABLE telemetry_quarantine RENAME TO unavailable"); err != nil {
		t.Fatal(err)
	}
	failed := httptest.NewRequest(http.MethodPost, "/internal/access-log", strings.NewReader(body))
	failed.Header.Set("Authorization", "Bearer x")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, failed)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("failed quarantine status = %d", w.Code)
	}
	if _, err := db.Exec("ALTER TABLE unavailable RENAME TO telemetry_quarantine"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/internal/access-log", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer x")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	for id, want := range map[int64]int{reused: 0, stable: 1} {
		var rows, requests int
		if err := db.QueryRow(`SELECT
			(SELECT COUNT(*) FROM host_access_log WHERE route_id = ?),
			(SELECT COALESCE(SUM(requests), 0) FROM log_rollups WHERE route_id = ?)`, id, id).Scan(&rows, &requests); err != nil {
			t.Fatal(err)
		}
		if rows != want || requests != want {
			t.Errorf("route %d: rows=%d requests=%d, want %d each", id, rows, requests, want)
		}
	}
	if len(reusedLive) != 0 || len(stableLive) != 1 || (<-stableLive).URI != "/new" {
		t.Errorf("live entries: reused=%d stable=%d, want 0 and 1", len(reusedLive), len(stableLive))
	}
}

// TestIngest_UnauthenticatedRejected keeps the 401 contract on the publicly
// reachable ingest path.
func TestIngest_UnauthenticatedRejected(t *testing.T) {
	h := &IngestHandler{
		Logger:   slog.Default(),
		AuthNode: func(ctx context.Context, token string) (int64, bool) { return 0, false },
	}
	req := httptest.NewRequest(http.MethodPost, "/internal/access-log", strings.NewReader("{}"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// TestIngest_StoreFailureNotAcked: a failed write must answer non-2xx (so the
// agent retries) and leave no partial batch behind to be double counted.
func TestIngest_StoreFailureNotAcked(t *testing.T) {
	db := openResolveTestDB(t)
	rid := insertRoute(t, db, 2, "own.example", "", "", "active")
	if _, err := db.Exec(`DROP TABLE log_rollups`); err != nil {
		t.Fatal(err)
	}
	h := &IngestHandler{
		Store:  New(func() *sql.DB { return db }, 100),
		Broker: NewBroker(),
		Logger: slog.Default(),
		ResolveRoutes: func(ctx context.Context, nodeID int64) (NodeRouteIndex, error) {
			return LoadNodeRouteIndex(ctx, db, nodeID, "")
		},
		AuthNode: func(ctx context.Context, token string) (int64, bool) { return 2, true },
	}
	line := `{"ts":1700000000,"status":200,"request":{"method":"GET","uri":"/","host":"own.example"}}`
	req := httptest.NewRequest(http.MethodPost, "/internal/access-log", strings.NewReader(line+"\n"+line))
	req.Header.Set("Authorization", "Bearer x")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code < 300 {
		t.Fatalf("status = %d, want non-2xx", rec.Code)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM host_access_log WHERE route_id = ?", rid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("raw rows = %d, want 0", n)
	}
}

func TestTruncUTF8(t *testing.T) {
	if got := truncUTF8("aé", 2); got != "a" {
		t.Fatalf("truncUTF8 = %q, want %q", got, "a")
	}
}

// TestIngest_RetryAfterLostAckNotDoubleCounted: the agent resends a committed
// batch when the 204 is lost; the resend must ack without storing it again.
func TestIngest_RetryAfterLostAckNotDoubleCounted(t *testing.T) {
	db := openResolveTestDB(t)
	rid := insertRoute(t, db, 2, "own.example", "", "", "active")
	h := &IngestHandler{
		Store:  New(func() *sql.DB { return db }, 100),
		Broker: NewBroker(),
		Logger: slog.Default(),
		ResolveRoutes: func(ctx context.Context, nodeID int64) (NodeRouteIndex, error) {
			return LoadNodeRouteIndex(ctx, db, nodeID, "")
		},
		AuthNode: func(ctx context.Context, token string) (int64, bool) { return 2, true },
	}
	post := func(body string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/internal/access-log", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer x")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
	}
	a := `{"ts":1700000000,"status":200,"request":{"method":"GET","uri":"/","host":"own.example"}}`
	b := `{"ts":1700000001,"status":200,"request":{"method":"GET","uri":"/","host":"own.example"}}`
	post(a + "\n" + a)
	post(a + "\n" + a) // retry of the same batch
	post(b)            // a different batch

	var rows, reqs int
	if err := db.QueryRow("SELECT COUNT(*) FROM host_access_log WHERE route_id = ?", rid).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT COALESCE(SUM(requests),0) FROM log_rollups WHERE route_id = ?", rid).Scan(&reqs); err != nil {
		t.Fatal(err)
	}
	if rows != 3 || reqs != 3 {
		t.Fatalf("rows=%d requests=%d, want 3/3", rows, reqs)
	}
}

func TestIngestBoundsFutureTimestampsBeforeRollup(t *testing.T) {
	db := openResolveTestDB(t)
	rid := insertRoute(t, db, 1, "own.example", "", "", "active")
	h := &IngestHandler{
		Store:  New(func() *sql.DB { return db }, 100),
		Broker: NewBroker(),
		Logger: slog.Default(),
		ResolveRoutes: func(ctx context.Context, nodeID int64) (NodeRouteIndex, error) {
			return LoadNodeRouteIndex(ctx, db, nodeID, "")
		},
		AuthNode: func(context.Context, string) (int64, bool) { return 1, true },
	}
	start := time.Now()
	// The second timestamp also exceeds the range of int64 nanoseconds.
	for _, ts := range []string{"4070908800", "253402300799", "4070908800"} {
		body := `{"ts":` + ts + `,"request":{"host":"own.example","uri":"/"}}`
		req := httptest.NewRequest(http.MethodPost, "/internal/access-log", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer x")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
	}
	end := time.Now()
	ctx := context.Background()
	entries, err := h.Store.Recent(ctx, rid, 10)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries = %+v, err = %v, want two distinct batches", entries, err)
	}
	for _, e := range entries {
		if e.TS.Before(start) || e.TS.After(end) {
			t.Errorf("timestamp %v outside ingest interval [%v, %v]", e.TS, start, end)
		}
	}
	buckets, err := h.Store.RollupSeries(ctx, rid, start.UTC().Truncate(time.Hour), end)
	if err != nil {
		t.Fatal(err)
	}
	var requests int64
	for _, bucket := range buckets {
		requests += bucket.Requests
	}
	if requests != 2 {
		t.Fatalf("rollups during ingest = %+v, want two requests", buckets)
	}
}

func TestResolveWildcardAlias(t *testing.T) {
	idx := NodeRouteIndex{
		"*.shop.example":    {{id: 44}},
		"demo.shop.example": {{id: 45, prefix: "/api"}},
	}
	for _, tc := range []struct {
		host, uri string
		want      int64
	}{
		{"x.shop.example", "/", 44},
		{"demo.shop.example", "/api/1", 45},
		{"demo.shop.example", "/other", 44},
		{"a.b.shop.example", "/", 0},
	} {
		if got, _ := idx.Resolve(tc.host, tc.uri); got != tc.want {
			t.Errorf("Resolve(%q,%q)=%d want %d", tc.host, tc.uri, got, tc.want)
		}
	}
}

func TestNodeRouteIndexReservesPanel(t *testing.T) {
	db := openResolveTestDB(t)
	wild := insertRoute(t, db, 1, "shop.example.test", "", "*.example.test", "active")
	insertRoute(t, db, 1, "panel.example.test", "/api", "", "active")
	idx, err := LoadNodeRouteIndex(context.Background(), db, 1, "Panel.example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"panel.example.test", "PANEL.example.test:443", "panel.example.test.:443"} {
		for _, uri := range []string{"/auth/reset?token=dummy", "/api/v1"} {
			if id, ok := idx.Resolve(host, uri); ok {
				t.Errorf("%s%s resolved to %d", host, uri, id)
			}
		}
	}
	if id, ok := idx.Resolve("other.example.test", "/"); !ok || id != wild {
		t.Errorf("wildcard resolved to %d,%v, want %d,true", id, ok, wild)
	}
}

func TestStripPortBrackets(t *testing.T) {
	for in, want := range map[string]string{
		"[:80":            "",
		"[:":              "",
		"[":               "",
		":":               "",
		"[[:x:80":         "",
		"[::1]":           "::1",
		"[::1]:443":       "::1",
		"2001:db8::1":     "2001:db8::1",
		"example.com:443": "example.com",
	} {
		if got := stripPort(in); got != want {
			t.Errorf("stripPort(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIngestSkipsMalformedHostLine(t *testing.T) {
	db := openResolveTestDB(t)
	rid := insertRoute(t, db, 1, "own.example", "", "", "active")
	h := &IngestHandler{
		Store:  New(func() *sql.DB { return db }, 100),
		Broker: NewBroker(),
		Logger: slog.Default(),
		ResolveRoutes: func(ctx context.Context, nodeID int64) (NodeRouteIndex, error) {
			return LoadNodeRouteIndex(ctx, db, nodeID, "")
		},
		AuthNode: func(context.Context, string) (int64, bool) { return 1, true },
	}
	body := `{"request":{"host":"[:80"}}
{"ts":1700000000,"request":{"host":"own.example:443","uri":"/ok"}}
{"request":{"host":"[[:x:80"}}`
	req := httptest.NewRequest(http.MethodPost, "/internal/access-log", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer x")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	var n int
	var id int64
	if err := db.QueryRow("SELECT COUNT(*), MIN(route_id) FROM host_access_log").Scan(&n, &id); err != nil {
		t.Fatal(err)
	}
	if n != 1 || id != rid {
		t.Errorf("got %d rows for route %d, want one for %d", n, id, rid)
	}
}
