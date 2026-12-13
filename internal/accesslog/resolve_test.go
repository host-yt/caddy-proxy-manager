package accesslog

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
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

func testIndex(t *testing.T, routes []caddyapi.Route, settings caddyapi.NodeSettings) NodeRouteIndex {
	t.Helper()
	idx, err := NewNodeRouteIndex(caddyapi.BuildNodeConfig(routes, settings))
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

// TestIngest_CrossNodePoisoningRejected is the end-to-end regression: an
// authenticated node-agent POSTing a log line for a host served by a different
// node must not create a row on that other node's route.
func TestIngest_CrossNodePoisoningRejected(t *testing.T) {
	db := openResolveTestDB(t)
	const victim = 1
	const attackerRoute = 2

	getDB := func() *sql.DB { return db }
	h := &IngestHandler{
		Store:  New(getDB, 100),
		Broker: NewBroker(),
		Logger: slog.Default(),
		ResolveRoutes: func(ctx context.Context, nodeID int64) (NodeRouteIndex, error) {
			if nodeID != 2 {
				return nil, nil
			}
			return testIndex(t, []caddyapi.Route{{ID: "2", Hosts: []string{"attacker.example"}}}, caddyapi.NodeSettings{}), nil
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
	const rid = 2
	if _, err := db.Exec(`DROP TABLE log_rollups`); err != nil {
		t.Fatal(err)
	}
	h := &IngestHandler{
		Store:  New(func() *sql.DB { return db }, 100),
		Broker: NewBroker(),
		Logger: slog.Default(),
		ResolveRoutes: func(ctx context.Context, nodeID int64) (NodeRouteIndex, error) {
			return testIndex(t, []caddyapi.Route{{ID: "2", Hosts: []string{"own.example"}}}, caddyapi.NodeSettings{}), nil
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
	const rid = 2
	h := &IngestHandler{
		Store:  New(func() *sql.DB { return db }, 100),
		Broker: NewBroker(),
		Logger: slog.Default(),
		ResolveRoutes: func(ctx context.Context, nodeID int64) (NodeRouteIndex, error) {
			return testIndex(t, []caddyapi.Route{{ID: "2", Hosts: []string{"own.example"}}}, caddyapi.NodeSettings{}), nil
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

func TestResolveGeneratedMatchers(t *testing.T) {
	idx := testIndex(t, []caddyapi.Route{
		{ID: "44", Hosts: []string{"*.shop.example"}},
		{ID: "45", Hosts: []string{"demo.shop.example"}, PathPrefix: "/tok", External: true, StripPathPrefix: true},
		{ID: "46", Hosts: []string{"panel.shop.example"}, PathPrefix: "/auth/reset"},
	}, caddyapi.NodeSettings{
		PanelRoute:    &caddyapi.Route{ID: "panel_self", Hosts: []string{"panel.shop.example"}},
		WstunnelRoute: &caddyapi.WstunnelRoute{NodeID: 1, Hostname: "node.shop.example", Port: 443},
	})
	for _, tc := range []struct {
		host, uri string
		want      int64
	}{
		{"x.shop.example", "/", 44},
		{"DEMO.shop.example:443", "/%74OK/a?q=1", 45},
		{"demo.shop.example", "/tokX", 44},
		{"demo.shop.example", "/tok/../other", 44},
		{"a.b.shop.example", "/", 0},
		{"PANEL.shop.example:443", "/auth/reset?token=sample", 0},
		{"node.shop.example", "/wg-tunnel", 0},
		{"node.shop.example", "/other", 44},
	} {
		if got, ok := idx.Resolve(tc.host, tc.uri); got != tc.want || ok != (tc.want != 0) {
			t.Errorf("Resolve(%q,%q)=%d,%v want %d", tc.host, tc.uri, got, ok, tc.want)
		}
	}
}

func TestRedactPasswordResetURI(t *testing.T) {
	for input, want := range map[string]string{
		"/auth/reset?token=sample&other=value": "/auth/reset",
		"/auth/%72eset?token=sample":           "/auth/%72eset",
		"/other?token=sample":                  "/other?token=sample",
		"/api/wg/register?token=sample":        "/api/wg/register",
	} {
		if got := RedactURI(input); got != want {
			t.Errorf("RedactURI(%q)=%q want %q", input, got, want)
		}
	}
}
