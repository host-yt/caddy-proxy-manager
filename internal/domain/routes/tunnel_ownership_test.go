package routes

import (
	"context"
	"log/slog"
	"slices"
	"testing"
)

func TestBuildRoutesRequiresTunnelOwnership(t *testing.T) {
	db := migratedSQLite(t)
	id := seedWP1(t, db, "", "")
	for _, q := range []string{
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id) VALUES (2, 'edge2', 'http://n2:2019', 1)`,
		`INSERT INTO route_node_assignments (route_id, node_id) VALUES (10, 2)`,
		`INSERT INTO customer_wg_peer (id, client_id, node_id, name, assigned_ip, status, peer_group_id)
		  VALUES (1, 1, 1, 'owned', '100.96.0.1', 'active', 'group-a'),
		         (2, 2, 2, 'foreign-member', '100.96.0.2', 'active', 'group-a'),
		         (3, 2, 1, 'foreign-single', '100.96.0.3', 'active', NULL)`,
		`UPDATE routes SET via_wg_peer_id = 1, sso_via_wg_peer_id = 3,
			dns_resolver_via_wg_peer_id = 3 WHERE id = 10`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}

	svc := &Service{DB: db, Logger: slog.Default()}
	ctx := context.Background()
	built, ids, err := svc.buildRoutesForNode(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	route := pickWP1(t, built, ids, id)
	if route.UpstreamIP != "100.96.0.1" || route.SSOResolver != "" || route.DNSResolverViaWGPeerIP != "" {
		t.Errorf("unexpected peer selection: upstream=%q SSO=%q DNS=%q", route.UpstreamIP, route.SSOResolver, route.DNSResolverViaWGPeerIP)
	}

	assertNotBuilt := func(nodeID int64) {
		t.Helper()
		_, ids, err := svc.buildRoutesForNode(ctx, nodeID)
		if err != nil || slices.Contains(ids, id) {
			t.Fatalf("build on node %d: ids=%v err=%v; route must fail closed", nodeID, ids, err)
		}
	}
	assertNotBuilt(2) // A member of the same HA group still needs the same owner.
	if _, err := db.Exec(`UPDATE routes SET via_wg_peer_id = 3 WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	assertNotBuilt(1) // A foreign standalone peer must not fall back to the service backend.
}

func TestDeleteTunnelDisablesDependentRoutes(t *testing.T) {
	db := migratedSQLite(t)
	seedWP1(t, db, "", "")
	for _, q := range []string{
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id) VALUES (2, 'edge2', 'http://n2:2019', 1)`,
		`INSERT INTO route_node_assignments (route_id, node_id) VALUES (10, 2)`,
		`INSERT INTO customer_wg_peer (id, client_id, node_id, name, assigned_ip)
		  VALUES (1, 1, 1, 'removed', '100.96.0.1'), (2, 1, 1, 'kept', '100.96.0.2')`,
		`UPDATE routes SET via_wg_peer_id = 1, sso_via_wg_peer_id = 2,
			status = 'disabled', disabled_reason = 'service_suspended' WHERE id = 10`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, status, dns_resolver_via_wg_peer_id)
		  VALUES (11, 1, 1, 'dns.example', 8080, 'active', 1),
		         (12, 1, 1, 'unrelated.example', 8080, 'active', 2)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	// Long debounce keeps the test focused on DB state; stop timers at cleanup.
	svc := &Service{DB: db, Logger: slog.Default(), PushDebounceMs: 60_000}
	t.Cleanup(func() {
		for _, timer := range svc.debouncers {
			timer.Stop()
		}
	})
	if err := svc.DeleteTunnel(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`SELECT COUNT(*) FROM customer_wg_peer WHERE id = 1`,
		`SELECT 1 - COUNT(*) FROM routes WHERE id = 10 AND (status = 'disabled' AND
			disabled_reason = 'tunnel_unavailable' AND via_wg_peer_id IS NULL AND sso_via_wg_peer_id = 2)`,
		`SELECT 1 - COUNT(*) FROM routes WHERE id = 11 AND (status = 'disabled' AND
			disabled_reason = 'tunnel_unavailable' AND dns_resolver_via_wg_peer_id IS NULL)`,
		`SELECT 1 - COUNT(*) FROM routes WHERE id = 12 AND (status = 'active' AND dns_resolver_via_wg_peer_id = 2)`,
		`SELECT 2 - COUNT(*) FROM node_push_pending WHERE node_id IN (1, 2) AND seq > pushed_seq`,
	} {
		var count int
		if err := db.QueryRow(q).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s: got %d, err=%v", q, count, err)
		}
	}
}
