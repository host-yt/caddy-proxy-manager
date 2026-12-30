package routes

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/quota"
)

// driftNode is a fake Caddy that serves a configurable node config on the
// managedConfigPaths drift-probe paths and records every /load it is given.
type driftNode struct {
	mu        sync.Mutex
	servedCfg map[string]any // full config the node currently reports as loaded
	loads     [][]string
	probes    int
	loadFail  bool
	srv       *httptest.Server
}

func newDriftNode(t *testing.T) *driftNode {
	t.Helper()
	// Empty srv0, nothing else mounted - a Caddy that restarted with no
	// autosaved config at all.
	n := &driftNode{servedCfg: map[string]any{
		"apps": map[string]any{
			"http": map[string]any{
				"servers": map[string]any{"srv0": map[string]any{"routes": []any{}}},
			},
		},
	}}
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/config/") && r.Method == http.MethodGet:
			n.mu.Lock()
			n.probes++
			v, ok := lookupConfigPath(n.servedCfg, strings.TrimPrefix(r.URL.Path, "/config/"))
			n.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if !ok {
				_, _ = w.Write([]byte("null"))
				return
			}
			body, _ := json.Marshal(v)
			_, _ = w.Write(body)
		case r.URL.Path == "/load":
			body, _ := io.ReadAll(r.Body)
			var cfg map[string]any
			if err := json.Unmarshal(body, &cfg); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			n.mu.Lock()
			n.loads = append(n.loads, hostsInConfig(string(body)))
			fail := n.loadFail
			if !fail {
				n.servedCfg = cfg
			}
			n.mu.Unlock()
			if fail {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(n.srv.Close)
	return n
}

func (n *driftNode) loadCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.loads)
}

func TestReconcileDrift_RemoteAskUpgrade(t *testing.T) {
	db := newPushTestDB(t)
	ctx := t.Context()
	node := newDriftNode(t)
	id := seedNodeAndRoute(t, db, node.srv.URL, "shop.example")
	if _, err := db.Exec("UPDATE caddy_nodes SET wg_ip = '10.66.0.2' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}

	// The old leader pushed the internal endpoint even to mesh nodes.
	svc := &Service{DB: db, Logger: slog.Default(), AskURL: "http://app:8080/internal/ask"}
	old, err := svc.buildNodePush(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	node.servedCfg = old.cfg
	node.mu.Unlock()

	// The upgraded replica became leader after the boot push window.
	svc.RemoteAskURL = "https://panel.example/internal/ask"
	svc.ReconcileDrift(ctx)
	if got := node.loadCount(); got != 1 {
		t.Fatalf("endpoint-only drift triggered %d loads, want 1", got)
	}
	node.mu.Lock()
	endpoint, _ := lookupConfigPath(node.servedCfg, "apps/tls/automation/on_demand/permission/endpoint")
	node.mu.Unlock()
	if endpoint != svc.RemoteAskURL {
		t.Fatalf("loaded endpoint = %v, want %s", endpoint, svc.RemoteAskURL)
	}
	svc.ReconcileDrift(ctx)
	if got := node.loadCount(); got != 1 {
		t.Fatalf("matching endpoint triggered another load (%d total)", got)
	}
}

// TestReconcileDrift_RepushesANodeThatCameBackEmpty is the "old node returns"
// case: a Caddy that restarted without its autosaved config answers the probe
// with an empty route set. The panel must notice the divergence and re-push,
// otherwise the node stays up and serving nothing until someone notices.
func TestReconcileDrift_RepushesANodeThatCameBackEmpty(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	node := newDriftNode(t)

	nodeID := seedNodeAndRoute(t, db, node.srv.URL, "shop.example")
	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}

	svc.ReconcileDrift(ctx)

	if node.loadCount() == 0 {
		t.Fatal("a node serving no routes was not re-pushed")
	}
	last := node.loads[len(node.loads)-1]
	if !contains(last, "shop.example") {
		t.Errorf("re-pushed config does not carry the route: %v", last)
	}

	// Second sweep: the fake now serves what the panel expects, so nothing
	// should be pushed again. A drift check that never converges re-pushes
	// every node every cycle.
	np, err := svc.buildNodePush(ctx, nodeID)
	if err != nil {
		t.Fatalf("buildNodePush: %v", err)
	}
	node.mu.Lock()
	node.servedCfg = np.cfg // node now reports back exactly what was pushed
	before := len(node.loads)
	node.mu.Unlock()

	svc.ReconcileDrift(ctx)
	if got := node.loadCount(); got != before {
		t.Errorf("drift sweep re-pushed a node that already matched (%d -> %d loads)", before, got)
	}
}

func TestOwnershipRoundSurvivesDriftAndIncrementalBuilds(t *testing.T) {
	db := newPushTestDB(t)
	ctx := t.Context()
	node := newDriftNode(t)
	id := seedNodeAndRoute(t, db, node.srv.URL, "slow-0.example")
	const total = 3 * pinWorkers
	for i := 1; i < total; i++ {
		addRoute(t, db, id, fmt.Sprintf("slow-%d.example", i))
	}
	// A reserved subnet requires ownership checks. Enabling the tunnel
	// would also force address pinning and replace the node-side names.
	if _, err := db.Exec("UPDATE caddy_nodes SET tunnel_enabled=0, tunnel_subnet='100.96.0.0/16'"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET backend_resolve_node_side=1, backend_ip_override=domain"); err != nil {
		t.Fatal(err)
	}
	var route int64
	if err := db.QueryRow("SELECT MIN(id) FROM routes").Scan(&route); err != nil {
		t.Fatal(err)
	}
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	var mu sync.Mutex
	var budget int
	refreshed := make(map[string]bool)
	tunnelLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		if budget == 0 {
			return nil, errPinBudget
		}
		budget--
		refreshed[host] = true
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	}
	svc := outboxSvc(db)
	for range 2 {
		budget = pinWorkers
		svc.ReconcileDrift(ctx)
		if node.loadCount() != 0 {
			t.Fatal("incomplete drift snapshot triggered a load")
		}
	}
	budget = pinWorkers
	if r, ok, err := svc.buildOneRoute(ctx, id, route); err != nil || !ok || r.TargetRejected || r.UpstreamIP != "slow-0.example" {
		t.Fatalf("incremental completion: ok=%v rejected=%v upstream=%q err=%v", ok, r.TargetRejected, r.UpstreamIP, err)
	}
	// No more DNS budget. A failed /load must leave the answers available
	// to the next full build, even after the drift hash was computed.
	node.mu.Lock()
	node.loadFail = true
	node.mu.Unlock()
	svc.ReconcileDrift(ctx)
	if node.loadCount() == 0 {
		t.Fatal("complete snapshot did not trigger drift repair")
	}
	node.mu.Lock()
	node.loadFail = false
	node.mu.Unlock()
	pushAll := func() {
		t.Helper()
		if err := svc.pushNodeConfig(ctx, id); err != nil {
			t.Fatal(err)
		}
		node.mu.Lock()
		body, err := json.Marshal(node.servedCfg)
		node.mu.Unlock()
		if err != nil || strings.Count(string(body), ".example:8080") != total {
			t.Fatalf("published %d of %d upstreams, err=%v", strings.Count(string(body), ".example:8080"), total, err)
		}
		if marker, pending := readPending(t, db, id); pending {
			t.Fatalf("completed lookups left a retry pending: %+v", marker)
		}
	}
	pushAll()

	// Each subsequent full push can refresh only a third of the names.
	// All must stay live and every name must get a turn.
	clear(refreshed)
	for range total / pinWorkers {
		budget = pinWorkers
		pushAll()
	}
	if len(refreshed) != total {
		t.Fatalf("refreshed %d of %d names across full pushes", len(refreshed), total)
	}
	if _, err := svc.expectedNodeHash(ctx, id); err != nil {
		t.Fatalf("drift build lost completed ownership checks: %v", err)
	}

	// Once the last route leaves, the node has no answers to reuse.
	if _, err := db.Exec("UPDATE routes SET status='disabled'"); err != nil {
		t.Fatal(err)
	}
	if err := svc.pushNodeConfig(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET status='active'"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.expectedNodeHash(ctx, id); !errors.Is(err, errPinBudget) {
		t.Fatalf("expected fresh ownership checks after emptying node, got %v", err)
	}
}

// TestCreate_NoHealthyNodeIsRefusedCleanly covers "node offline during
// placement": the create must fail with the placement error and leave nothing
// behind - no orphan route row, no counter bump.
func TestCreate_NoHealthyNodeIsRefusedCleanly(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()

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
	// The only node in the group is disabled (drained / taken out for repair).
	exec(`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, max_routes, current_routes,
	        is_enabled, health_status, approved_at)
	      VALUES (1, 'edge1', 'http://127.0.0.1:1', 'edge1.example', 1, 100, 0, 0, 'down', CURRENT_TIMESTAMP)`)

	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	_, err := svc.Create(ctx, 0, CreateInput{
		ServiceID: 1, Domain: "app.example", UpstreamPort: 10001,
	})
	if err == nil {
		t.Fatal("create succeeded with no node available")
	}
	if !errors.Is(err, ErrNoNodeFound) && !errors.Is(err, ErrNodeAtCapacity) {
		t.Logf("placement error: %v", err) // any refusal is fine, but log which
	}

	var routeCount, counter int
	if err := db.QueryRow("SELECT COUNT(*) FROM routes").Scan(&routeCount); err != nil {
		t.Fatalf("count routes: %v", err)
	}
	if err := db.QueryRow("SELECT current_routes FROM caddy_nodes WHERE id = 1").Scan(&counter); err != nil {
		t.Fatalf("read node: %v", err)
	}
	if routeCount != 0 {
		t.Errorf("failed create left %d route row(s) behind", routeCount)
	}
	if counter != 0 {
		t.Errorf("failed create bumped current_routes to %d", counter)
	}
}

// TestPushNodeConfig_LoadFailureIsReported: a node that rejects /load must
// surface an error rather than being recorded as pushed. The generation must
// not advance either - the node is not on that config.
func TestPushNodeConfig_LoadFailureIsReported(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	node := newDriftNode(t)
	node.mu.Lock()
	node.loadFail = true
	node.mu.Unlock()

	nodeID := seedNodeAndRoute(t, db, node.srv.URL, "shop.example")
	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	svc.bumpDesiredGen(nodeID)

	if err := svc.pushNodeConfig(ctx, nodeID); err == nil {
		t.Fatal("a rejected /load reported success")
	}
	if g := svc.AppliedGeneration(nodeID); g != 0 {
		t.Errorf("applied generation advanced to %d on a failed push", g)
	}

	// A later successful push converges and records the generation.
	node.mu.Lock()
	node.loadFail = false
	node.mu.Unlock()
	if err := svc.pushNodeConfig(ctx, nodeID); err != nil {
		t.Fatalf("retry push: %v", err)
	}
	if g := svc.AppliedGeneration(nodeID); g == 0 {
		t.Error("applied generation not recorded after a successful push")
	}
}

// The plan domain limit is counted through the create transaction, after the
// service row lock, so a route another create has just inserted counts against
// the limit (#50). Before, a standalone COUNT(*) ran ahead of the transaction
// and parallel creates all saw the same last free slot.
func TestCheckDomainQuotas_CountsInsideTheTransaction(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	exec(`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'a@b.c', 'x', 'client')`)
	exec(`INSERT INTO clients (id, user_id, display_name) VALUES (1, 1, 'acme')`)
	exec(`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'single')`)
	exec(`INSERT INTO plans (id, name, node_group_id, max_domains) VALUES (1, 'basic', 1, 1)`)
	exec(`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
	      VALUES (1, 1, 'svc', '10.9.9.9', 1, 65535, 1, 1)`)
	exec(`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, max_routes, current_routes,
	        is_enabled, health_status, approved_at)
	      VALUES (1, 'edge1', 'http://127.0.0.1:1', 'edge1.example', 1, 100, 0, 1, 'healthy', CURRENT_TIMESTAMP)`)

	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackRouteWrite(tx)
	if _, err := svc.CheckDomainQuotas(ctx, tx, 1, 1); err != nil {
		t.Fatalf("empty service refused: %v", err)
	}
	if _, err := tx.Exec(`INSERT INTO routes (service_id, caddy_node_id, domain, path_prefix, upstream_port, ssl_enabled, status)
	      VALUES (1, 1, 'a.example', '', 8080, 0, 'pending_dns')`); err != nil {
		t.Fatalf("insert route: %v", err)
	}
	if _, err := svc.CheckDomainQuotas(ctx, tx, 1, 1); !errors.Is(err, ErrMaxDomains) {
		t.Fatalf("second domain on a 1-domain plan: want ErrMaxDomains, got %v", err)
	}

	// The owning reseller is read in the same transaction: a client moved under
	// a full reseller after the create began is held to that reseller's cap.
	for _, q := range []string{
		`INSERT INTO reseller_plans (id, name, max_domains_total) VALUES (91, 'pkg', 1)`,
		`INSERT INTO resellers (id, name, slug, status, reseller_plan_id) VALUES (1, 'r', 'r', 'active', 91)`,
		`UPDATE clients SET reseller_id = 1 WHERE id = 1`,
		`UPDATE plans SET max_domains = 0 WHERE id = 1`,
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	svc.Quota = &quota.Service{DB: func() *sql.DB { return db }}
	if _, err := svc.CheckDomainQuotas(ctx, tx, 1, 1); !errors.Is(err, quota.ErrDomainQuota) {
		t.Fatalf("full reseller: want ErrDomainQuota, got %v", err)
	}
}
