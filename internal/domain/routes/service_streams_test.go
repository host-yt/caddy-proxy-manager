package routes

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
)

func TestUnresolvedStreamsStayEligibleForRetry(t *testing.T) {
	db := newPushTestDB(t)
	srv, loads := countingNode(t, http.StatusOK)
	node := seedNodeAndRoute(t, db, srv.URL, "streams.example")
	if _, err := db.Exec(`INSERT INTO stream_routes
		(id, service_id, caddy_node_id, protocol, listen_port, upstream_port, backend_ip_override, status)
		VALUES (1, 1, ?, 'tcp', 15000, 10001, 'missing..example', 'active'),
		       (2, 1, ?, 'tcp', 15001, 10001, NULL, 'active')`, node, node); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO stream_upstreams (stream_route_id, address) VALUES (2, 'missing..example:10001')"); err != nil {
		t.Fatal(err)
	}
	svc := outboxSvc(db)
	svc.Layer4ModuleAvailable = true
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := svc.HoldTunnelIPs(t.Context(), tx, node, []string{"100.96.0.7"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	np, err := svc.buildNodePush(t.Context(), node)
	if err != nil {
		t.Fatal(err)
	}
	if len(np.settings.StreamRoutes) != 0 {
		t.Fatal("unresolved streams emitted")
	}
	if err := svc.pushNodeConfig(t.Context(), node); err != nil {
		t.Fatal(err)
	}
	if r, pending := readPending(t, db, node); !pending || r.pushed != 1 || r.seq != 2 || loads.Load() != 1 {
		t.Fatalf("DNS retry after load: marker=%+v loads=%d", r, loads.Load())
	}
	makeDue(t, db)
	svc.DrainPendingPushes(t.Context())
	if r, pending := readPending(t, db, node); !pending || r.pushed != 2 || r.seq != 3 || r.attempts != 2 || loads.Load() != 2 {
		t.Fatalf("persistent DNS failure: marker=%+v loads=%d", r, loads.Load())
	}
	var held bool
	if err := db.QueryRow(`SELECT h.release_seq > p.pushed_seq FROM customer_wg_ip_hold h
		JOIN node_push_pending p ON p.node_id=h.node_id WHERE h.node_id=?`, node).Scan(&held); err != nil || held {
		t.Fatalf("tunnel IP still held after load: held=%v err=%v", held, err)
	}
	for _, q := range []string{
		"UPDATE stream_routes SET backend_ip_override=NULL WHERE id=1",
		"UPDATE stream_upstreams SET address='10.9.9.9:10001' WHERE stream_route_id=2",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	streams, err := svc.buildStreamsForNode(t.Context(), node)
	if err != nil || len(streams) != 2 {
		t.Fatalf("after recovery: got %d streams, err=%v", len(streams), err)
	}
	makeDue(t, db)
	svc.DrainPendingPushes(t.Context())
	if _, pending := readPending(t, db, node); pending || loads.Load() != 3 {
		t.Fatalf("after retry: pending=%v, loads=%d", pending, loads.Load())
	}
}

func TestStreamDriftAfterCompletedDNSRound(t *testing.T) {
	db := newPushTestDB(t)
	node := newPoisonNode(t)
	nodeID := seedNodeAndRoute(t, db, node.srv.URL, "streams.example")
	if _, err := db.Exec(`INSERT INTO stream_routes
		(service_id, caddy_node_id, protocol, listen_port, upstream_port, backend_ip_override, status)
		VALUES (1, ?, 'tcp', 15000, 10001, 'tail.example', 'active')`, nodeID); err != nil {
		t.Fatal(err)
	}
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	var lookupErr error
	tunnelLookup = func(context.Context, string) ([]netip.Addr, error) {
		if lookupErr != nil {
			return nil, lookupErr
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.8")}, nil
	}
	svc := outboxSvc(db)
	svc.Layer4ModuleAvailable = true
	before, err := svc.expectedNodeHash(t.Context(), nodeID)
	if err != nil {
		t.Fatal(err)
	}
	// Model the tail of a large round whose refresh exceeds the shared budget.
	lookupErr = errPinBudget
	if after, err := svc.expectedNodeHash(t.Context(), nodeID); err != nil || after != before {
		t.Fatalf("interrupted refresh caused drift: before=%s after=%s err=%v", before, after, err)
	}
	if err := svc.pushNodeConfig(t.Context(), nodeID); err != nil {
		t.Fatal(err)
	}
	if _, pending := readPending(t, db, nodeID); pending || !strings.Contains(node.lastLoad(), `"dial":["10.0.0.8:10001"]`) {
		t.Fatalf("interrupted refresh lost the listener or requested a retry: pending=%v", pending)
	}
	// A real miss invalidates the previous answer, even on the next interruption.
	for _, failure := range []error{errors.New("DNS unavailable"), errPinBudget} {
		lookupErr = failure
		streams, retry, err := svc.buildStreamsWithPinStatus(t.Context(), nodeID)
		if err != nil || !retry || len(streams) != 0 {
			t.Fatalf("after %v: streams=%+v retry=%v err=%v", failure, streams, retry, err)
		}
	}
}

func TestUnresolvedRDPPrefixClosesBeforeDefault(t *testing.T) {
	db := lifecycleDB(t)
	if _, err := db.Exec(`INSERT INTO stream_routes
		(id, service_id, caddy_node_id, protocol, listen_port, upstream_port, status, match_mode, match_values, share_key, backend_ip_override)
		VALUES (1, 1, 1, 'tcp', 443, 3389, 'active', 'rdp', '', 'rdp:*', NULL),
		       (2, 1, 1, 'tcp', 443, 3389, 'active', 'rdp', 'team', 'rdp:team', 'team.example')`); err != nil {
		t.Fatal(err)
	}
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	lookupErr := errors.New("DNS unavailable")
	tunnelLookup = func(context.Context, string) ([]netip.Addr, error) {
		if lookupErr != nil {
			return nil, lookupErr
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.8")}, nil
	}
	svc := &Service{DB: db}
	build := func() string {
		t.Helper()
		streams, retry, err := svc.buildStreamsWithPinStatus(t.Context(), 1)
		if err != nil || retry != (lookupErr != nil) || len(streams) != 2 {
			t.Fatalf("streams=%+v retry=%v err=%v", streams, retry, err)
		}
		cfg := caddyapi.BuildNodeConfig(nil, caddyapi.NodeSettings{Layer4ModuleAvailable: true, StreamRoutes: streams})
		apps := cfg["apps"].(map[string]any)
		servers := apps["http"].(map[string]any)["servers"].(map[string]any)
		wrappers := servers["srv0"].(map[string]any)["listener_wrappers"].([]any)
		routes := wrappers[0].(map[string]any)["routes"].([]any)
		if len(routes) != 2 {
			t.Fatalf("shared RDP routes: %+v", routes)
		}
		prefix, _ := json.Marshal(routes[0])
		def, _ := json.Marshal(routes[1])
		if !strings.Contains(string(prefix), `"cookie_hash_regexp":"(?i)^(?:team)"`) ||
			!strings.Contains(string(prefix), `"pattern":":443$"`) ||
			!strings.Contains(string(def), `"rdp":{}`) || !strings.Contains(string(def), `"dial":["10.0.0.9:3389"]`) {
			t.Fatalf("prefix=%s default=%s", prefix, def)
		}
		return string(prefix)
	}
	if prefix := build(); !strings.Contains(prefix, `"handle":[{"handler":"close"}]`) || strings.Contains(prefix, `"dial"`) {
		t.Fatalf("unresolved prefix: %s", prefix)
	}
	lookupErr = nil
	if prefix := build(); !strings.Contains(prefix, `"dial":["10.0.0.8:3389"]`) || strings.Contains(prefix, `"handler":"close"`) {
		t.Fatalf("recovered prefix: %s", prefix)
	}
}

func TestStoredStreamScreensReservedPrimaryOnlyWithoutPool(t *testing.T) {
	db := lifecycleDB(t)
	t.Setenv("REDIS_ADDR", "10.0.0.9:10001") // service 1's address on the legacy port
	t.Setenv("APP_INTERNAL_HOST", "10.0.0.2")
	t.Setenv("CADDY_ADMIN_URL", "")
	for _, q := range []string{
		`UPDATE caddy_nodes SET tunnel_subnet = '100.96.0.0/16' WHERE id = 1`,
		`INSERT INTO stream_routes (id, service_id, caddy_node_id, protocol, listen_port, upstream_port, status)
		   VALUES (1, 1, 1, 'tcp', 15000, 10001, 'active'), (2, 1, 1, 'tcp', 15001, 10001, 'active')`,
		`INSERT INTO stream_upstreams (stream_route_id, address) VALUES (1, '10.0.0.9:10002')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	streams, err := svc.buildStreamsForNode(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(streams) != 1 || streams[0].ID != 1 ||
		len(streams[0].Upstreams) != 1 || streams[0].Upstreams[0].Address != "10.0.0.9:10002" {
		t.Fatalf("want only the stream using the safe pool, got %+v", streams)
	}
	var parked string
	if err := db.QueryRow("SELECT GROUP_CONCAT(id) FROM stream_routes WHERE quarantined_at IS NOT NULL").Scan(&parked); err != nil || parked != "2" {
		t.Fatalf("want only stream 2 quarantined, got %q, err=%v", parked, err)
	}
}

func TestStoredHTTPHostStreamPreservesIPv6(t *testing.T) {
	db := lifecycleDB(t)
	if _, err := db.Exec(`INSERT INTO stream_routes
		(service_id, caddy_node_id, protocol, listen_port, upstream_port, status, match_mode, match_values)
		VALUES (1, 1, 'tcp', 15000, 10001, 'active', 'http_host', '2001:0DB8::1,2001:0db8::1,2001:db8::1,app.example')`); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db}
	streams, err := svc.buildStreamsForNode(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"2001:0db8::1", "2001:db8::1", "app.example"}
	if len(streams) != 1 || !slices.Equal(streams[0].MatchValues, want) {
		t.Fatalf("stored stream = %+v, want matchers %v", streams, want)
	}
}

func TestStoredHTTPHostStreamPreservesRootDot(t *testing.T) {
	db := lifecycleDB(t)
	if _, err := db.Exec(`INSERT INTO stream_routes
		(service_id, caddy_node_id, protocol, listen_port, upstream_port, status, match_mode, match_values)
		VALUES (1, 1, 'tcp', 15000, 10001, 'active', 'http_host', 'App.Example.com.,app.example.com,app.example.com.')`); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db}
	streams, err := svc.buildStreamsForNode(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"app.example.com.", "app.example.com"}
	if len(streams) != 1 || !slices.Equal(streams[0].MatchValues, want) {
		t.Fatalf("stored stream = %+v, want distinct matchers %v", streams, want)
	}
}

// A suspended service's L4 streams must leave the node too: the stream's node
// is rebuilt on suspend and the builder skips streams of inactive services.
// Resume brings back only streams that are themselves still active.
func TestSuspendDropsServiceStreams(t *testing.T) {
	db := lifecycleDB(t)
	for _, q := range []string{
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES (2, 'edge2', 'http://127.0.0.1:1', 1, 1)`,
		`INSERT INTO stream_routes (id, service_id, caddy_node_id, protocol, listen_port, upstream_port, status)
		   VALUES (1, 1, 2, 'tcp', 25565, 25565, 'active'), (2, 1, 2, 'tcp', 25566, 25566, 'disabled')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	ctx := context.Background()
	streams := func() int {
		t.Helper()
		got, err := svc.buildStreamsForNode(ctx, 2)
		if err != nil {
			t.Fatalf("build streams: %v", err)
		}
		return len(got)
	}

	nodes, err := svc.serviceNodes(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range nodes {
		found = found || n == 2
	}
	if !found {
		t.Errorf("service nodes = %v, want the stream-only node 2 included", nodes)
	}
	if n := streams(); n != 1 {
		t.Fatalf("streams before suspend = %d, want 1", n)
	}
	if err := svc.SuspendService(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if n := streams(); n != 0 {
		t.Errorf("streams of suspended service = %d, want 0", n)
	}
	if err := svc.ResumeService(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if n := streams(); n != 1 {
		t.Errorf("streams after resume = %d, want 1 (the disabled one stays off)", n)
	}
}

// DeleteService runs in one transaction and unlinks the routes' WAF history so
// a reused SQLite route id cannot inherit it.
func TestDeleteServiceDetachesWAFEvents(t *testing.T) {
	db := lifecycleDB(t)
	if _, err := db.Exec(`INSERT INTO waf_events (route_id, ts, severity, rule_id, action) VALUES (10, '2026-01-01 00:00:00', 'low', 'r', 'detected')`); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	if err := svc.DeleteService(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	var routes, linked int
	if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM routes), (SELECT COUNT(*) FROM waf_events WHERE route_id IS NOT NULL)`).Scan(&routes, &linked); err != nil {
		t.Fatal(err)
	}
	if routes != 0 || linked != 0 {
		t.Errorf("routes=%d linked waf events=%d, want 0/0", routes, linked)
	}
}
