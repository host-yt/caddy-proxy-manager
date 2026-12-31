package routes

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

// recordingNode is a fake Caddy admin API that records the hosts of every
// config it is asked to load.
type recordingNode struct {
	mu    sync.Mutex
	loads [][]string
	srv   *httptest.Server
}

func newRecordingNode(t *testing.T) *recordingNode {
	t.Helper()
	n := &recordingNode{}
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/load" {
			body, _ := io.ReadAll(r.Body)
			n.mu.Lock()
			n.loads = append(n.loads, hostsInConfig(string(body)))
			n.mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(n.srv.Close)
	return n
}

func (n *recordingNode) lastLoad() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.loads) == 0 {
		return nil
	}
	return n.loads[len(n.loads)-1]
}

func TestHealthProbeRestoresMissingFailoverStandby(t *testing.T) {
	db := newPushTestDB(t)
	primary := seedCapacityFixture(t, db, 2)
	anchor, peer := newRecordingNode(t), newRecordingNode(t)
	if _, err := db.Exec("UPDATE node_groups SET mode='failover'"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE caddy_nodes SET api_url=?", anchor.srv.URL); err != nil {
		t.Fatal(err)
	}
	res, err := db.Exec(`INSERT INTO caddy_nodes (name, api_url, node_group_id, max_routes, is_enabled, health_status, approved_at)
		VALUES ('standby', ?, 1, 1, 1, 'down', CURRENT_TIMESTAMP)`, peer.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	secondary, _ := res.LastInsertId()
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	for i := range 2 {
		if _, err := svc.Create(t.Context(), 0, CreateInput{
			ServiceID: 1, Domain: fmt.Sprintf("app%d.example", i), UpstreamPort: 10001 + i, Disabled: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("UPDATE routes SET domain_verified=1, status='active'"); err != nil {
		t.Fatal(err)
	}
	svc.markHealth(secondary, "down")
	for range 2 {
		svc.HealthProbe(t.Context())
		var anchored, assigned, slots int
		if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM routes WHERE caddy_node_id=?),
			(SELECT COUNT(*) FROM route_node_assignments WHERE node_id=?), current_routes FROM caddy_nodes WHERE id=?`,
			primary, secondary, secondary).Scan(&anchored, &assigned, &slots); err != nil || anchored != 2 || assigned != 1 || slots != 1 {
			t.Fatalf("anchored=%d assigned=%d standby slots=%d err=%v", anchored, assigned, slots, err)
		}
	}
	if marker, pending := readPending(t, db, secondary); !pending || marker.seq != 1 {
		t.Fatalf("expected one durable standby push: %+v", marker)
	}
	if built, _, err := svc.buildRoutesForNode(t.Context(), secondary); err != nil || len(built) != 1 || built[0].TargetRejected {
		t.Fatalf("standby routes=%d err=%v", len(built), err)
	}
}

func TestAutoFailover_ActiveActiveKeepsTheDownMember(t *testing.T) {
	db := newPushTestDB(t)
	anchor := seedCapacityFixture(t, db, 5)
	if _, err := db.Exec("UPDATE node_groups SET mode='active_active'"); err != nil {
		t.Fatal(err)
	}
	dead, live := newRecordingNode(t), newRecordingNode(t)
	if _, err := db.Exec("UPDATE caddy_nodes SET api_url=?", dead.srv.URL); err != nil {
		t.Fatal(err)
	}
	res, err := db.Exec(`INSERT INTO caddy_nodes (name, api_url, node_group_id, max_routes, is_enabled, health_status, approved_at)
		VALUES ('peer', ?, 1, 5, 1, 'healthy', CURRENT_TIMESTAMP)`, live.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	peer, _ := res.LastInsertId()
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx(), AutoFailoverEnabled: true}
	if _, err := svc.Create(t.Context(), 0, CreateInput{
		ServiceID: 1, Domain: "app.example", UpstreamPort: 10001, Disabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"UPDATE routes SET domain_verified=1, status='active'",
		fmt.Sprintf("INSERT OR IGNORE INTO route_node_assignments (route_id, node_id) SELECT id, %d FROM routes", anchor),
		fmt.Sprintf("INSERT OR IGNORE INTO route_node_assignments (route_id, node_id) SELECT id, %d FROM routes", peer),
		"UPDATE caddy_nodes SET current_routes=1",
		fmt.Sprintf("UPDATE caddy_nodes SET health_status='down', last_seen_at=datetime('now','-1 hour') WHERE id=%d", anchor),
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc.AutoFailover(t.Context())
	var home int64
	var copies, slots int
	if err := db.QueryRow(`SELECT (SELECT caddy_node_id FROM routes LIMIT 1),
		(SELECT COUNT(*) FROM route_node_assignments), (SELECT SUM(current_routes) FROM caddy_nodes)`).Scan(&home, &copies, &slots); err != nil {
		t.Fatal(err)
	}
	if home != peer || copies != 2 || slots != 2 {
		t.Fatalf("home=%d copies=%d slots=%d, want home=%d copies=2 slots=2", home, copies, slots, peer)
	}
	if built, _, err := svc.buildRoutesForNode(t.Context(), anchor); err != nil || len(built) != 1 {
		t.Fatalf("returning member routes=%d err=%v", len(built), err)
	}
}

// A node restarted between two probes is never seen down, only empty.
func TestHealthProbeResyncsAQuicklyRestartedNode(t *testing.T) {
	db := newPushTestDB(t)
	node := seedCapacityFixture(t, db, 2)
	var live atomic.Value
	live.Store(`{"@id":"route_1"}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, live.Load().(string))
	}))
	t.Cleanup(srv.Close)
	if _, err := db.Exec("UPDATE caddy_nodes SET api_url=?", srv.URL); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	svc.HealthProbe(t.Context())
	if _, pending := readPending(t, db, node); pending {
		t.Fatal("push queued for an untouched node")
	}
	live.Store(`{}`)
	svc.HealthProbe(t.Context())
	// The background context is cancelled, so the queued push stays visible.
	for range 100 {
		if _, pending := readPending(t, db, node); pending {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no resync after the config was lost")
}

func TestHealthProbeFillsANewActiveActivePeer(t *testing.T) {
	db := newPushTestDB(t)
	anchor := seedCapacityFixture(t, db, 2)
	first, joined := newRecordingNode(t), newRecordingNode(t)
	if _, err := db.Exec("UPDATE caddy_nodes SET api_url=?", first.srv.URL); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	if _, err := svc.Create(t.Context(), 0, CreateInput{
		ServiceID: 1, Domain: "app.example", UpstreamPort: 10001, Disabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := db.Exec(`INSERT INTO caddy_nodes (name, api_url, node_group_id, max_routes, is_enabled, health_status, approved_at)
		VALUES ('joined', ?, 1, 2, 1, 'healthy', CURRENT_TIMESTAMP)`, joined.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	peer, _ := res.LastInsertId()
	for _, q := range []string{
		"UPDATE node_groups SET mode='active_active'",
		"UPDATE routes SET domain_verified=1, status='active'",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		svc.HealthProbe(t.Context())
		var copies, slots int
		if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM route_node_assignments WHERE node_id IN (?, ?)),
			current_routes FROM caddy_nodes WHERE id=?`, anchor, peer, peer).Scan(&copies, &slots); err != nil || copies != 2 || slots != 1 {
			t.Fatalf("copies=%d peer slots=%d err=%v", copies, slots, err)
		}
	}
	if built, _, err := svc.buildRoutesForNode(t.Context(), peer); err != nil || len(built) != 1 || built[0].TargetRejected {
		t.Fatalf("peer routes=%d err=%v", len(built), err)
	}
}

func TestHealthProbeResyncsAnEmptyNodeOnFirstSight(t *testing.T) {
	db := newPushTestDB(t)
	node := seedCapacityFixture(t, db, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(srv.Close)
	if _, err := db.Exec("UPDATE caddy_nodes SET api_url=?, current_routes=1", srv.URL); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	svc.HealthProbe(t.Context())
	if _, pending := readPending(t, db, node); !pending {
		t.Fatal("no resync for an empty node that should hold routes")
	}
}

func TestHealthProbeResyncsAStreamOnlyNode(t *testing.T) {
	for name, running := range map[string]string{
		"first sight":        `{}`,
		"dedicated listener": `{"apps":{"layer4":{"servers":{"udp_15000":{}}}}}`,
		"shared listener":    `{"apps":{"http":{"servers":{"srv0":{"listener_wrappers":[{"wrapper":"layer4"}]}}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			db := newPushTestDB(t)
			node := seedCapacityFixture(t, db, 2)
			var live atomic.Value
			live.Store(running)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, live.Load().(string))
			}))
			t.Cleanup(srv.Close)
			if _, err := db.Exec("UPDATE caddy_nodes SET api_url = ?", srv.URL); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO stream_routes (service_id, caddy_node_id, protocol, listen_port, upstream_port)
				VALUES (1, ?, 'udp', 15000, 10001)`, node); err != nil {
				t.Fatal(err)
			}
			svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx(), Layer4ModuleAvailable: true}
			svc.HealthProbe(t.Context())
			if running != `{}` {
				if _, pending := readPending(t, db, node); pending {
					t.Fatal("push queued while the stream config was present")
				}
				live.Store(`{}`)
				svc.HealthProbe(t.Context())
			}
			if _, pending := readPending(t, db, node); !pending {
				t.Fatal("no resync queued for the missing stream config")
			}
		})
	}
}

func TestAutoFailoverMovesStreamsWithoutHTTPRoutes(t *testing.T) {
	db := newPushTestDB(t)
	source := seedCapacityFixture(t, db, 2)
	srv, loads := countingNode(t, http.StatusOK)
	for _, q := range []string{
		"UPDATE node_groups SET mode = 'failover'",
		"UPDATE caddy_nodes SET health_status = 'down', last_seen_at = datetime('now', '-1 hour')",
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, health_status, priority, approved_at, modules_probed_at, has_l4)
		 VALUES (2, 'stock', 'http://127.0.0.1:2', 1, 'healthy', 20, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 0),
		        (3, 'occupied', 'http://127.0.0.1:3', 1, 'healthy', 10, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 1)`,
		`INSERT INTO stream_routes (id, service_id, caddy_node_id, protocol, listen_port, upstream_port, status)
		 VALUES (1, 1, 1, 'both', 15000, 10001, 'active'),
		        (2, 1, 1, 'tcp', 15001, 10001, 'disabled'),
		        (3, 1, 3, 'udp', 15000, 10001, 'active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, health_status, approved_at)
		VALUES (4, 'available', ?, 1, 'healthy', CURRENT_TIMESTAMP)`, srv.URL); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), AutoFailoverEnabled: true, Layer4ModuleAvailable: true}
	svc.AutoFailover(t.Context())
	for id, want := range map[int64]int64{1: 4, 2: source, 3: 3} {
		var got int64
		if err := db.QueryRow("SELECT caddy_node_id FROM stream_routes WHERE id = ?", id).Scan(&got); err != nil || got != want {
			t.Errorf("stream %d on node %d, want %d (err %v)", id, got, want, err)
		}
	}
	if loads.Load() != 1 {
		t.Errorf("destination loads = %d, want 1", loads.Load())
	}
	if _, pending := readPending(t, db, source); !pending {
		t.Error("source cleanup push was not queued")
	}
}

func TestFailoverPlacementPrefersHealthyCapacity(t *testing.T) {
	db := newPushTestDB(t)
	healthy := seedCapacityFixture(t, db, 10)
	for _, q := range []string{
		"UPDATE node_groups SET mode='failover'",
		`INSERT INTO caddy_nodes (name, api_url, public_hostname, node_group_id, max_routes, is_enabled, health_status, priority, approved_at)
		 VALUES ('preferred', 'http://127.0.0.1:2', 'preferred.example', 1, 10, 1, 'down', 200, CURRENT_TIMESTAMP)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	primary, nodes, _, err := nodePlacement(t.Context(), db, 1)
	if err != nil || primary != healthy || len(nodes) != 1 || nodes[0] != healthy {
		t.Fatalf("primary=%d nodes=%v err=%v, want only healthy node %d", primary, nodes, err, healthy)
	}
	if _, err := db.Exec("UPDATE caddy_nodes SET health_status='unknown' WHERE name='preferred'"); err != nil {
		t.Fatal(err)
	}
	primary, nodes, _, err = nodePlacement(t.Context(), db, 1)
	if err != nil || primary != healthy || len(nodes) != 2 {
		t.Fatalf("primary=%d nodes=%v err=%v, want healthy primary with unprobed standby", primary, nodes, err)
	}
}

// TestAutoFailover_MovesRoutesOffADownNode is the edge-failover drill: a node
// that has been down past the grace window must hand its routes to a healthy
// peer in the same group, and that peer must actually be pushed the config -
// moving the row without a push would leave the site down.
func TestAutoFailover_MovesRoutesOffADownNode(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	healthy := newRecordingNode(t)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	exec(`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'a@b.c', 'x', 'client')`)
	exec(`INSERT INTO clients (id, user_id, display_name) VALUES (1, 1, 'acme')`)
	exec(`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'failover')`)
	exec(`INSERT INTO plans (id, name, node_group_id, max_domains) VALUES (1, 'basic', 1, 0)`)
	exec(`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
	      VALUES (1, 1, 'svc', '10.9.9.9', 1, 65535, 1, 1)`)
	// Node 1 went down 30 minutes ago (past the 5-minute grace window).
	exec(`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, max_routes, current_routes,
	        is_enabled, health_status, last_seen_at, approved_at)
	      VALUES (1, 'edge-down', 'http://127.0.0.1:1', 'down.example', 1, 100, 2, 1, 'down',
	              datetime('now', '-30 minutes'), CURRENT_TIMESTAMP)`)
	exec(`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, max_routes, current_routes,
	        is_enabled, health_status, last_seen_at, approved_at)
	      VALUES (2, 'edge-ok', ?, 'ok.example', 1, 100, 0, 1, 'healthy', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		healthy.srv.URL)
	exec(`INSERT INTO routes (id, service_id, caddy_node_id, domain, path_prefix, upstream_port, ssl_enabled, status, domain_verified)
	      VALUES (1, 1, 1, 'shop.example', '', 8080, 0, 'active', 1)`)
	exec(`INSERT INTO routes (id, service_id, caddy_node_id, domain, path_prefix, upstream_port, ssl_enabled, status, domain_verified)
	      VALUES (2, 1, 1, 'blog.example', '', 8081, 0, 'active', 1)`)

	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	// Failover switch off (the default): nothing may move.
	svc.AutoFailover(ctx)
	var onHealthy int
	if err := db.QueryRow("SELECT COUNT(*) FROM routes WHERE caddy_node_id = 2").Scan(&onHealthy); err != nil {
		t.Fatalf("count moved routes: %v", err)
	}
	if onHealthy != 0 {
		t.Fatalf("%d routes moved with failover disabled", onHealthy)
	}
	// The saved setting turns it on even without the env default.
	exec("INSERT INTO settings (`key`, value) VALUES ('failover.auto_enabled', '1')")
	svc.AutoFailover(ctx)

	if err := db.QueryRow("SELECT COUNT(*) FROM routes WHERE caddy_node_id = 2").Scan(&onHealthy); err != nil {
		t.Fatalf("count moved routes: %v", err)
	}
	if onHealthy != 2 {
		t.Fatalf("%d of 2 routes moved to the healthy node", onHealthy)
	}

	last := healthy.lastLoad()
	if last == nil {
		t.Fatal("healthy node was never pushed a config after the failover")
	}
	for _, want := range []string{"shop.example", "blog.example"} {
		if !contains(last, want) {
			t.Errorf("%s missing from the config pushed to the healthy node: %v", want, last)
		}
	}

	// Counters follow the move, so capacity stays truthful afterwards.
	var downCount, okCount int
	if err := db.QueryRow("SELECT current_routes FROM caddy_nodes WHERE id = 1").Scan(&downCount); err != nil {
		t.Fatalf("read down node: %v", err)
	}
	if err := db.QueryRow("SELECT current_routes FROM caddy_nodes WHERE id = 2").Scan(&okCount); err != nil {
		t.Fatalf("read healthy node: %v", err)
	}
	if downCount != 0 || okCount != 2 {
		t.Errorf("current_routes after failover: down=%d healthy=%d, want 0 and 2", downCount, okCount)
	}
}

// A tunneled route cannot follow (its wg interface lives on the dead node), so
// it must stay put and be surfaced rather than silently moved to a node where
// the backend is unreachable.
func TestAutoFailover_LeavesTunneledRoutesInPlace(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	healthy := newRecordingNode(t)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	exec(`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'a@b.c', 'x', 'client')`)
	exec(`INSERT INTO clients (id, user_id, display_name) VALUES (1, 1, 'acme')`)
	exec(`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'failover')`)
	exec(`INSERT INTO plans (id, name, node_group_id, max_domains) VALUES (1, 'basic', 1, 0)`)
	exec(`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
	      VALUES (1, 1, 'svc', '10.9.9.9', 1, 65535, 1, 1)`)
	exec(`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, max_routes, current_routes,
	        is_enabled, health_status, last_seen_at, approved_at)
	      VALUES (1, 'edge-down', 'http://127.0.0.1:1', 'down.example', 1, 100, 1, 1, 'down',
	              datetime('now', '-30 minutes'), CURRENT_TIMESTAMP)`)
	exec(`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, max_routes, current_routes,
	        is_enabled, health_status, last_seen_at, approved_at)
	      VALUES (2, 'edge-ok', ?, 'ok.example', 1, 100, 0, 1, 'healthy', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		healthy.srv.URL)
	exec(`INSERT INTO customer_wg_peer (id, client_id, node_id, name, assigned_ip, status)
	      VALUES (1, 1, 1, 'peer1', '10.77.0.5', 'active')`)
	exec(`INSERT INTO routes (id, service_id, caddy_node_id, domain, path_prefix, upstream_port, ssl_enabled,
	        status, domain_verified, via_wg_peer_id)
	      VALUES (1, 1, 1, 'tunnel.example', '', 8080, 0, 'active', 1, 1)`)

	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), AutoFailoverEnabled: true}
	svc.AutoFailover(ctx)

	var nodeID int64
	if err := db.QueryRow("SELECT caddy_node_id FROM routes WHERE id = 1").Scan(&nodeID); err != nil {
		t.Fatalf("read route: %v", err)
	}
	if nodeID != 1 {
		t.Errorf("tunneled route moved to node %d; its WG interface only exists on node 1", nodeID)
	}

	exec(`WITH RECURSIVE ids(i) AS (SELECT 2 UNION ALL SELECT i+1 FROM ids WHERE i < ?)
	      INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, status, domain_verified, via_wg_peer_id)
	      SELECT i, 1, 1, 'tunnel' || i || '.example', 8080, 'active', 1, 1 FROM ids`, failoverBatch)
	addRoute(t, db, 1, "later.example")
	exec("UPDATE caddy_nodes SET current_routes=?, max_routes=? WHERE id=1", failoverBatch+1, failoverBatch+1)
	svc.AutoFailover(ctx)
	svc.AutoFailover(ctx)
	if !contains(healthy.lastLoad(), "later.example") {
		t.Fatal("route after a full batch of tunnel routes did not move")
	}
	exec("UPDATE routes SET via_wg_peer_id=NULL WHERE id=1")
	svc.AutoFailover(ctx)
	if !contains(healthy.lastLoad(), "tunnel.example") {
		t.Fatal("sweep did not return to the first route")
	}
}

// A peer with one free slot must take exactly one route: the rest stay on the
// down node (counted there) instead of overloading the only healthy peer, and
// neither counter drifts from the real route placement (#49).
func TestAutoFailover_RespectsPeerCapacity(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	healthy := newRecordingNode(t)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	exec(`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'a@b.c', 'x', 'client')`)
	exec(`INSERT INTO clients (id, user_id, display_name) VALUES (1, 1, 'acme')`)
	exec(`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'single')`)
	exec(`INSERT INTO plans (id, name, node_group_id, max_domains) VALUES (1, 'basic', 1, 0)`)
	exec(`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
	      VALUES (1, 1, 'svc', '10.9.9.9', 1, 65535, 1, 1)`)
	exec(`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, max_routes, current_routes,
	        is_enabled, health_status, last_seen_at, approved_at)
	      VALUES (1, 'edge-down', 'http://127.0.0.1:1', 'down.example', 1, 100, 3, 1, 'down',
	              datetime('now', '-30 minutes'), CURRENT_TIMESTAMP)`)
	exec(`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, max_routes, current_routes,
	        is_enabled, health_status, last_seen_at, approved_at)
	      VALUES (2, 'edge-ok', ?, 'ok.example', 1, 5, 4, 1, 'healthy', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		healthy.srv.URL)
	for i, d := range []string{"a.example", "b.example", "c.example"} {
		exec(`INSERT INTO routes (id, service_id, caddy_node_id, domain, path_prefix, upstream_port, ssl_enabled, status, domain_verified)
		      VALUES (?, 1, 1, ?, '', ?, 0, 'active', 1)`, i+1, d, 8080+i)
	}

	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), AutoFailoverEnabled: true}
	svc.AutoFailover(ctx)

	count := func(q string) int {
		t.Helper()
		var n int
		if err := db.QueryRow(q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	if moved := count("SELECT COUNT(*) FROM routes WHERE caddy_node_id = 2"); moved != 1 {
		t.Fatalf("%d routes moved onto a peer with 1 free slot, want 1", moved)
	}
	if got := count("SELECT current_routes FROM caddy_nodes WHERE id = 2"); got != 5 {
		t.Errorf("healthy current_routes = %d, want 5 (its max)", got)
	}
	if got := count("SELECT current_routes FROM caddy_nodes WHERE id = 1"); got != 2 {
		t.Errorf("down current_routes = %d, want 2 (routes not moved stay counted)", got)
	}
}

func TestFailoverSkipsIncompatibleDestinations(t *testing.T) {
	for _, tc := range []struct {
		name              string
		badWarm, goodWarm int
	}{
		{"free slots", 0, 0},
		{"warm to free", 1, 0},
		{"full warm copies", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newPushTestDB(t)
			src := seedNodeAndRoute(t, db, "http://down.example", "shop.example")
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := db.Exec(q, args...); err != nil {
					t.Fatal(err)
				}
			}
			exec("UPDATE caddy_nodes SET current_routes = 1, health_status = 'down' WHERE id = ?", src)
			exec(`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, max_routes,
			      current_routes, is_enabled, health_status, approved_at, priority, tunnel_subnet)
			      VALUES (2, 'bad', 'http://bad.example', 'bad.example', 1, 1, ?, 1, 'healthy', CURRENT_TIMESTAMP, 10, '100.96.0.0/16'),
			             (3, 'good', 'http://good.example', 'good.example', 1, 1, ?, 1, 'healthy', CURRENT_TIMESTAMP, 1, '100.97.0.0/16')`,
				tc.badWarm, tc.goodWarm)
			exec("UPDATE services SET backend_ip = '100.96.0.8' WHERE id = 1")
			var rid int64
			if err := db.QueryRow("SELECT id FROM routes WHERE domain = 'shop.example'").Scan(&rid); err != nil {
				t.Fatal(err)
			}
			if tc.badWarm == 1 {
				exec("INSERT INTO route_node_assignments (route_id, node_id) VALUES (?, ?), (?, 2)", rid, src, rid)
			}
			if tc.goodWarm == 1 {
				exec("INSERT INTO route_node_assignments (route_id, node_id) VALUES (?, 3)", rid)
			}
			plans := ResolveFailoverPlacements(t.Context(), db, []int64{rid})
			dest, err := (&Service{DB: db}).failoverRoute(t.Context(), rid, src, 1, plans[rid])
			if err != nil || dest != 3 {
				t.Fatalf("destination = %d, err = %v", dest, err)
			}
			for id, want := range map[int64]int{src: 0, 2: tc.badWarm, 3: 1} {
				var got int
				if err := db.QueryRow("SELECT current_routes FROM caddy_nodes WHERE id = ?", id).Scan(&got); err != nil || got != want {
					t.Fatalf("node %d load = %d, want %d, err = %v", id, got, want, err)
				}
			}
		})
	}
}

func TestFailoverSharesLookupsAcrossRoutes(t *testing.T) {
	db := lifecycleDB(t)
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`UPDATE routes SET backend_ip_override = CASE id WHEN 10 THEN 'Shared.example' ELSE 'shared.example' END`); err != nil {
		t.Fatal(err)
	}
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	var mu sync.Mutex
	calls := 0
	peer := netip.MustParseAddr("100.96.0.8")
	tunnelLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if !strings.EqualFold(host, "shared.example") || db.Stats().InUse != 0 {
			t.Errorf("unexpected lookup of %q with %d busy connections", host, db.Stats().InUse)
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.9"), peer}, nil
	}
	plans := ResolveFailoverPlacements(t.Context(), db, []int64{10, 11, 99})
	if calls != 1 || plans[99].Err == nil {
		t.Fatalf("calls=%d, missing route error=%v", calls, plans[99].Err)
	}
	for id, name := range map[int64]string{10: "Shared.example", 11: "shared.example"} {
		p := plans[id]
		if p.Err != nil || len(p.Answers.hosts) != 1 {
			t.Fatalf("route %d preflight: %+v", id, p)
		}
		if got := p.Answers.hosts[name]; len(got) != 2 || got[1] != peer {
			t.Fatalf("route %d lost its DNS answers: %+v", id, p)
		}
	}
}

func TestFailoverResolvesOnlyScreenedFallbacks(t *testing.T) {
	db := lifecycleDB(t)
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`UPDATE routes SET backend_ip_override = CASE id WHEN 12 THEN 'fallback.example' ELSE 'unused.example' END`,
		`INSERT INTO route_upstreams (route_id, host, port, enabled) VALUES
		 (10,'10.0.0.8',80,1), (11,'pool.example',80,1), (12,'POOL.example',2019,1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	var mu sync.Mutex
	var calls []string
	tunnelLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, strings.ToLower(host))
		if db.Stats().InUse != 0 {
			t.Errorf("lookup of %q while holding a connection", host)
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
	}
	plans := ResolveFailoverPlacements(t.Context(), db, []int64{10, 11, 12})
	if got := strings.Join(calls, ","); got != "pool.example,fallback.example" {
		t.Fatalf("unexpected DNS order: %s", got)
	}
	for id, plan := range plans {
		if plan.Err != nil {
			t.Fatalf("route %d: %v", id, plan.Err)
		}
		if _, ok := plan.Answers.hosts["unused.example"]; ok {
			t.Fatalf("route %d required an unused primary", id)
		}
	}
	if len(plans[12].Answers.hosts["fallback.example"]) != 1 {
		t.Fatal("a rejected pool needs the primary answer")
	}
}

func TestFailoverFallbackDoesNotWaitForUnrelatedDNS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		prev := tunnelLookup
		t.Cleanup(func() { tunnelLookup = prev })
		tunnelLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			if host == "slow.example" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
		}
		plans := make(map[int64]FailoverPlacement)
		for id, host := range []string{"pool.example", "10.0.0.8"} {
			p := placementTargets{primary: fmt.Sprintf("fallback%d.example", id), pool: []caddyapi.Upstream{{Host: host, Port: 2019}}}
			answers, err := p.preflight(func() (*streamguard.InfraTargets, error) { return streamguard.New(), nil })
			if err != nil {
				t.Fatal(err)
			}
			plans[int64(id)] = FailoverPlacement{Answers: answers}
		}
		plans[2] = FailoverPlacement{Answers: &PlacementDNS{hosts: map[string][]netip.Addr{"slow.example": nil}}}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		resolveFailoverDNS(ctx, plans)
		for id := range 2 {
			plan := plans[int64(id)]
			if plan.Err != nil || len(plan.Answers.hosts[fmt.Sprintf("fallback%d.example", id)]) != 1 {
				t.Fatalf("route %d lost its fallback: %+v", id, plan)
			}
		}
		if plans[2].Err != context.DeadlineExceeded {
			t.Fatalf("slow lookup = %v", plans[2].Err)
		}
	})
}

func TestFailoverDNSBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		prev := tunnelLookup
		t.Cleanup(func() { tunnelLookup = prev })
		var mu sync.Mutex
		active, peak := 0, 0
		tunnelLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			if host == "unused.example" {
				t.Error("healthy pool spent DNS budget on the primary")
			}
			mu.Lock()
			active++
			peak = max(peak, active)
			mu.Unlock()
			<-ctx.Done()
			mu.Lock()
			active--
			mu.Unlock()
			return nil, ctx.Err()
		}
		pooled := placementTargets{primary: "unused.example", pool: []caddyapi.Upstream{{Host: "10.0.0.8", Port: 80}}}
		answers, err := pooled.preflight(func() (*streamguard.InfraTargets, error) { return streamguard.New(), nil })
		if err != nil {
			t.Fatal(err)
		}
		plans := map[int64]FailoverPlacement{0: {Answers: &PlacementDNS{}}, -1: {Answers: answers}}
		for i := range 100 {
			hosts := map[string][]netip.Addr{fmt.Sprintf("slow-%d.example", i): nil}
			plans[int64(i+1)] = FailoverPlacement{Answers: &PlacementDNS{hosts: hosts}}
		}
		start := time.Now()
		resolveFailoverDNS(t.Context(), plans)
		if elapsed := time.Since(start); elapsed != buildDNSBudget || peak != buildDNSWorkers || active != 0 {
			t.Fatalf("DNS spent %v, peak=%d active=%d", elapsed, peak, active)
		}
		if t.Context().Err() != nil || plans[0].Err != nil {
			t.Fatal("DNS exhaustion blocked an unrelated literal route")
		}
		if plans[-1].Err != nil || len(answers.hosts) != 0 {
			t.Fatal("DNS exhaustion blocked a healthy pool")
		}
		var deferred int
		for _, plan := range plans {
			if plan.Err == context.DeadlineExceeded {
				deferred++
			}
		}
		if deferred == 0 || deferred == 100 {
			t.Fatalf("deferred %d routes, want only unfinished lookups", deferred)
		}
	})
}

func TestHealthProbe_BlockedAdminTransportDoesNotFailOver(t *testing.T) {
	t.Setenv("HPG_ADMIN_PROXY_PORTS", "2021")
	db := newPushTestDB(t)
	id := seedNodeAndRoute(t, db, "http://10.66.0.2:2019", "shop.example")
	if _, err := db.Exec(`UPDATE caddy_nodes SET admin_proxy_key_enc = 'enc', allow_unauthenticated_admin = 0,
	        last_seen_at = datetime('now', '-30 minutes'), current_routes = 1 WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	peer := newRecordingNode(t)
	if _, err := db.Exec(`INSERT INTO caddy_nodes (name, api_url, public_hostname, node_group_id, max_routes,
	        is_enabled, health_status, approved_at)
	      VALUES ('edge2', ?, 'edge2.example', 1, 100, 1, 'healthy', CURRENT_TIMESTAMP)`, peer.srv.URL); err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	svc := &Service{
		DB:                  db,
		Logger:              slog.New(slog.NewTextHandler(&logs, nil)),
		AutoFailoverEnabled: true,
		DecryptNodeSecret:   func(string) (string, error) { return "key", nil },
	}
	sweep := func() (string, int64) {
		t.Helper()
		svc.HealthProbe(t.Context())
		svc.AutoFailover(t.Context())
		var status string
		var home int64
		if err := db.QueryRow(`SELECT n.health_status, r.caddy_node_id FROM caddy_nodes n, routes r
		        WHERE n.id = ? AND n.last_seen_at < datetime('now', '-10 minutes') AND r.domain = 'shop.example'`, id).Scan(&status, &home); err != nil {
			t.Fatalf("read placement and stale last contact: %v", err)
		}
		return status, home
	}
	if status, home := sweep(); status != "unknown" || home != id || !strings.Contains(logs.String(), "admin transport unavailable") {
		t.Fatalf("blocked probe: status=%q home=%d logs=%s", status, home, logs.String())
	}
	if !svc.markHealthAndChanged(id, "healthy") {
		t.Fatal("restoring admin access should trigger a resync")
	}
	// Once the panel can try a connection, a real refusal still counts.
	if _, err := db.Exec("UPDATE caddy_nodes SET api_url = 'http://127.0.0.1:1' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	if status, home := sweep(); status != "down" || home == id {
		t.Fatalf("failed probe: status=%q home=%d", status, home)
	}
}

// A failed probe must not refresh last_seen_at, or the failover grace window
// restarts every sweep and a dead node is never failed over.
func TestHealthProbe_FailedProbeKeepsLastSeen(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	healthy := newRecordingNode(t)
	if _, err := db.Exec(`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'failover')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, max_routes,
	        is_enabled, health_status, last_seen_at, approved_at)
	      VALUES (1, 'edge-down', 'http://127.0.0.1:1', 'down.example', 1, 100, 1, 'down',
	              datetime('now', '-30 minutes'), CURRENT_TIMESTAMP),
	             (2, 'edge-ok', ?, 'ok.example', 1, 100, 1, 'unknown',
	              datetime('now', '-30 minutes'), CURRENT_TIMESTAMP)`, healthy.srv.URL); err != nil {
		t.Fatal(err)
	}

	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	svc.HealthProbe(ctx)

	stale := func(id int) bool {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM caddy_nodes
		        WHERE id = ? AND last_seen_at < datetime('now', '-10 minutes')`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	if !stale(1) {
		t.Error("failed probe refreshed last_seen_at on the down node")
	}
	if stale(2) {
		t.Error("successful probe did not refresh last_seen_at")
	}
}
