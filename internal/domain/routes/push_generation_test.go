package routes

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

// newPushTestDB brings up a real migrated SQLite schema, the same path a
// db_driver=sqlite install takes, so the config build runs its actual queries.
func newPushTestDB(t *testing.T) *sql.DB {
	t.Helper()
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	dsn := sqlitetest.MigratedCopy(t, "hpg.db")
	db, err := store.Open(ctx, "sqlite3", dsn, 10*time.Second)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestWstunnelRateLimitRequiresNodeDeclaration(t *testing.T) {
	db := newPushTestDB(t)
	id := seedNodeAndRoute(t, db, "http://node.invalid:2019", "app.example")
	svc := &Service{DB: db, Logger: slog.Default(), RateLimitModuleAvailable: true}
	for _, tc := range []struct {
		probed, available bool
	}{
		{false, false},
		{false, true}, // even a stored flag is ignored without a declaration
		{true, false},
		{true, true},
	} {
		if _, err := db.Exec(`UPDATE caddy_nodes SET tunnel_enabled = 1, tunnel_transport = 'wss',
			tunnel_endpoint = 'wg.example.com', tunnel_wstunnel_port = 51823,
			modules_probed_at = CASE WHEN ? THEN CURRENT_TIMESTAMP END, has_rate_limit = ? WHERE id = ?`,
			tc.probed, tc.available, id); err != nil {
			t.Fatal(err)
		}
		np, err := svc.buildNodePush(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if !tc.probed && !np.settings.RateLimitModuleAvailable {
			t.Error("ordinary route lost its global module fallback")
		}
		body, err := json.Marshal(np.cfg)
		if err != nil || !strings.Contains(string(body), "/wg-tunnel*") {
			t.Fatalf("missing WSS route: %v", err)
		}
		if got := strings.Contains(string(body), `"handler":"rate_limit"`); got != (tc.probed && tc.available) {
			t.Errorf("probed=%v available=%v: rate_limit=%v", tc.probed, tc.available, got)
		}
	}
}

// TestPushNodeConfig_NoStaleSnapshotOverwrite is the regression for the push
// race: the config used to be built before the per-node lock was taken, so a
// push that blocked on the lock could afterwards /load a snapshot older than
// the state another writer had already pushed, silently reverting it.
func TestPushNodeConfig_NoStaleSnapshotOverwrite(t *testing.T) {
	assertNoStaleSnapshot(t, func(svc *Service, _ *sql.DB, nodeID int64) {
		svc.bumpDesiredGen(nodeID)
	})
}

// Cross-replica variant: the newer change is committed by ANOTHER replica, so
// this replica's in-memory generation never moves. Only the shared marker seq
// records it; the push must still not finish on its stale snapshot.
func TestPushNodeConfig_NoStaleSnapshotAcrossReplicas(t *testing.T) {
	assertNoStaleSnapshot(t, func(svc *Service, db *sql.DB, nodeID int64) {
		other := &Service{DB: db, Logger: svc.Logger} // a second panel replica
		if err := other.markPushPending(context.Background(), db, nodeID); err != nil {
			t.Fatal(err)
		}
	})
}

// assertNoStaleSnapshot holds the fake node's first /load open. While it is
// held, a second route is committed and markNewer records that change - exactly
// the window that used to lose the newer state. The push must not finish on
// the stale snapshot.
func assertNoStaleSnapshot(t *testing.T, markNewer func(svc *Service, db *sql.DB, nodeID int64)) {
	t.Helper()
	db := newPushTestDB(t)
	ctx := context.Background()

	var (
		mu       sync.Mutex
		loads    [][]string // hosts seen in each /load, in order
		firstHit = make(chan struct{})
		release  = make(chan struct{})
		hits     int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/load" {
			w.WriteHeader(http.StatusOK)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		hits++
		n := hits
		loads = append(loads, hostsInConfig(string(body)))
		mu.Unlock()
		if n == 1 {
			close(firstHit)
			<-release // hold the first load open across the racing commit
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	nodeID := seedNodeAndRoute(t, db, srv.URL, "first.example")

	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	markNewer(svc, db, nodeID) // the push that is about to run

	done := make(chan error, 1)
	go func() { done <- svc.pushNodeConfig(ctx, nodeID) }()

	<-firstHit
	// Newer state lands while the first /load is still in flight.
	addRoute(t, db, nodeID, "second.example")
	markNewer(svc, db, nodeID)
	close(release)

	if err := <-done; err != nil {
		t.Fatalf("pushNodeConfig: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(loads) < 2 {
		t.Fatalf("only %d /load call(s); the newer state was never pushed: %v", len(loads), loads)
	}
	last := loads[len(loads)-1]
	if !contains(last, "second.example") {
		t.Errorf("node left without the newer route; last /load hosts = %v", last)
	}
	if !contains(last, "first.example") {
		t.Errorf("node lost the original route; last /load hosts = %v", last)
	}
}

// TestPushGenerations tracks the desired/applied bookkeeping itself.
func TestPushGenerations(t *testing.T) {
	s := &Service{}
	if g := s.currentGen(1); g != 0 {
		t.Fatalf("fresh node generation = %d, want 0", g)
	}
	if g := s.bumpDesiredGen(1); g != 1 {
		t.Fatalf("first bump = %d, want 1", g)
	}
	s.bumpDesiredGen(1)
	if g := s.currentGen(1); g != 2 {
		t.Fatalf("generation = %d, want 2", g)
	}
	if s.currentGen(2) != 0 {
		t.Error("generations must be per node")
	}
	s.recordApplied(1, 2)
	s.recordApplied(1, 1) // an older push must never move applied backwards
	if g := s.AppliedGeneration(1); g != 2 {
		t.Fatalf("applied = %d, want 2", g)
	}
}

// seedNodeAndRoute creates the minimum object graph a config build walks:
// user -> client -> plan/group -> service -> node -> one active route.
func seedNodeAndRoute(t *testing.T, db *sql.DB, apiURL, domain string) int64 {
	t.Helper()
	exec := func(q string, args ...any) sql.Result {
		t.Helper()
		res, err := db.Exec(q, args...)
		if err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
		return res
	}
	exec(`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'a@b.c', 'x', 'client')`)
	exec(`INSERT INTO clients (id, user_id, display_name) VALUES (1, 1, 'acme')`)
	exec(`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'single')`)
	exec(`INSERT INTO plans (id, name, node_group_id) VALUES (1, 'basic', 1)`)
	exec(`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
	      VALUES (1, 1, 'svc', '10.9.9.9', 1, 65535, 1, 1)`)
	res := exec(`INSERT INTO caddy_nodes (name, api_url, public_hostname, node_group_id, is_enabled, health_status, approved_at)
	             VALUES ('edge1', ?, 'edge1.example', 1, 1, 'healthy', CURRENT_TIMESTAMP)`, apiURL)
	nodeID, _ := res.LastInsertId()
	addRoute(t, db, nodeID, domain)
	return nodeID
}

func addRoute(t *testing.T, db *sql.DB, nodeID int64, domain string) {
	t.Helper()
	if _, err := db.Exec(
		`INSERT INTO routes (service_id, caddy_node_id, domain, path_prefix, upstream_port, ssl_enabled, status, domain_verified)
		 VALUES (1, ?, ?, '', 8080, 0, 'active', 1)`, nodeID, domain); err != nil {
		t.Fatalf("insert route %s: %v", domain, err)
	}
}

// hostsInConfig pulls every host matcher value out of a Caddy /load body.
func hostsInConfig(body string) []string {
	var cfg any
	if err := json.Unmarshal([]byte(body), &cfg); err != nil {
		return nil
	}
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, vv := range t {
				if k == "host" {
					if list, ok := vv.([]any); ok {
						for _, h := range list {
							if s, ok := h.(string); ok {
								out = append(out, s)
							}
						}
					}
					continue
				}
				walk(vv)
			}
		case []any:
			for _, vv := range t {
				walk(vv)
			}
		}
	}
	walk(cfg)
	return out
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if strings.EqualFold(s, want) {
			return true
		}
	}
	return false
}

func TestPushIsolatesInvalidStoredSettings(t *testing.T) {
	db := newPushTestDB(t)
	node := newPoisonNode(t)
	nodeID := seedNodeAndRoute(t, db, node.srv.URL, "good.example")
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'b@b.c', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 2, 'second')`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		 VALUES (2, 2, 'other', '10.9.9.8', 1, 65535, 1, 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO routes
		(id, service_id, caddy_node_id, domain, upstream_port, status, domain_verified, access_deny) VALUES
		(10, 2, ?, 'auth.example', 8081, 'active', 1, ''),
		(11, 2, ?, 'acl.example', 8082, 'active', 1, 'poison'),
		(12, 2, ?, 'xn--z.example.com', 8083, 'active', 1, ''),
		(13, 2, ?, 'legacy.example', 8084, 'active', 1, '10.0.0.0/08')`,
		nodeID, nodeID, nodeID, nodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO route_basic_auth_users (route_id, username, bcrypt_hash)
		VALUES (10, '{poison}', 'hash')`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	svc := &Service{DB: db, Logger: slog.Default()}
	if err := svc.pushNodeConfig(ctx, nodeID); err != nil {
		t.Fatal(err)
	}
	live := node.lastLoad()
	if !strings.Contains(live, "10.9.9.9:8080") || !strings.Contains(live, "10.9.9.8:8084") ||
		!strings.Contains(live, "10.0.0.0/8") || strings.Contains(live, "/08") ||
		strings.Contains(live, "xn--z") || strings.Count(live, "X-Hpg-Quarantine") != 2 {
		t.Fatalf("unexpected node config: %s", live)
	}
	ids := []int64{10, 11, 12}
	res, err := svc.CompileResults(ctx, ids)
	if err != nil || res[10].Status != compileQuarantined || res[11].Status != compileQuarantined || res[12].Status != compileNotEmitted {
		t.Fatalf("compile results %v, error %v", res, err)
	}

	if _, err := db.Exec("UPDATE route_basic_auth_users SET username='alice' WHERE route_id=10"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET access_deny='192.0.2.0/24' WHERE id=11"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET domain='fixed.example' WHERE id=12"); err != nil {
		t.Fatal(err)
	}
	if err := svc.pushNodeConfig(ctx, nodeID); err != nil {
		t.Fatal(err)
	}
	live = node.lastLoad()
	if strings.Contains(live, "X-Hpg-Quarantine") || !strings.Contains(live, "fixed.example") ||
		!strings.Contains(live, "alice") || !strings.Contains(live, "192.0.2.0/24") {
		t.Fatalf("corrected routes missing: %s", live)
	}
}

func TestPushSelectsAskByNode(t *testing.T) {
	db := newPushTestDB(t)
	id := seedNodeAndRoute(t, db, "https://edge.example:2021", "app.example")
	svc := &Service{DB: db, Logger: slog.Default(), AskURL: "http://app:8080/internal/ask", RemoteAskURL: "https://panel.example/internal/ask"}
	check := func(want string) {
		t.Helper()
		np, err := svc.buildNodePush(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if np.settings.AskURL != want {
			t.Fatalf("ask endpoint = %q, want %q", np.settings.AskURL, want)
		}
		if len(np.built) != 1 || np.built[0].PanelBaseURL != panelBaseURL(want) {
			t.Fatalf("route callbacks do not use %q", want)
		}
	}
	check(svc.RemoteAskURL) // Manual registration omits wg_ip.
	for _, tc := range []struct{ apiURL, meshIP, want string }{
		{"http://10.66.0.2:2021", "", svc.RemoteAskURL},
		{"http://caddy:2019", "", svc.AskURL},
		{"http://[::1]:2019", "", svc.AskURL},
		{"unix:///run/caddy.sock", "", svc.AskURL},
		{"http://caddy:2019", "10.66.0.2", svc.RemoteAskURL},
		{"http://10.66.0.2:2021", "10.66.0.2", svc.RemoteAskURL},
	} {
		if _, err := db.Exec("UPDATE caddy_nodes SET api_url = ?, wg_ip = NULLIF(?, '') WHERE id = ?", tc.apiURL, tc.meshIP, id); err != nil {
			t.Fatal(err)
		}
		check(tc.want)
	}
}
