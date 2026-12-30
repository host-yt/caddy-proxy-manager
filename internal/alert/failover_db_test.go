package alert

import (
	"context"
	"fmt"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
)

type nopResyncer struct{ *routes.Service }

func (nopResyncer) Resync(context.Context, int64) error { return nil }

// A tunnel-backed route may only fail over to a sibling that holds the same
// client's peer for every tunnel it uses (backend, SSO, DNS resolver) and has
// its tunnel enabled; anything else would dial a peer address that, on the
// sibling, can belong to another tenant, or no tunnel at all.
func TestAutoFailoverRequiresDestinationTunnel(t *testing.T) {
	db := openAlertDB(t)
	for _, q := range []string{
		`PRAGMA foreign_keys = OFF`,
		`INSERT INTO node_groups (id, name, mode) VALUES (1, 'edges', 'failover')`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		  VALUES (1, 1, 'svc', '192.0.2.20', 1, 65535, 1, 1)`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, is_enabled, health_status, approved_at)
		  VALUES (1, 'primary', 'http://n1', 1, 1, 'down', CURRENT_TIMESTAMP),
		         (2, 'standby', 'http://n2', 1, 1, 'healthy', CURRENT_TIMESTAMP)`,
		`INSERT INTO customer_wg_peer (id, client_id, node_id, peer_group_id, name, assigned_ip, status) VALUES
		  (1, 1, 1, NULL,  'standalone',  '100.96.0.2', 'active'),
		  (2, 1, 1, 'ha',  'ha primary',  '100.96.0.3', 'active'),
		  (3, 1, 2, 'ha',  'ha standby',  '100.96.0.3', 'active'),
		  (4, 1, 1, 'rev', 'rev primary', '100.96.0.4', 'active'),
		  (5, 1, 2, 'rev', 'rev standby', '100.96.0.4', 'revoked'),
		  (6, 1, 1, 'mix', 'own primary', '100.96.0.5', 'active'),
		  (7, 2, 2, 'mix', 'foreign',     '100.96.0.5', 'active')`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, status, via_wg_peer_id)
		  VALUES (1, 1, 1, 'plain.example', 80, 'active', NULL),
		         (2, 1, 1, 'standalone.example', 80, 'active', 1),
		         (3, 1, 1, 'ha.example', 80, 'active', 2),
		         (4, 1, 1, 'revoked.example', 80, 'active', 4),
		         (5, 1, 1, 'foreign.example', 80, 'active', 6),
		         (13, 1, 1, 'override.example', 80, 'active', NULL)`,
		`UPDATE routes SET backend_ip_override='100.96.0.5' WHERE id=13`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, status,
		                    sso_provider_url, sso_via_wg_peer_id, dns_resolver_ip, dns_resolver_via_wg_peer_id, backend_resolve_node_side)
		  VALUES (6, 1, 1, 'sso-standalone.example', 80, 'active', 'https://idp.internal', 1, NULL, NULL, 0),
		         (7, 1, 1, 'sso-unused.example', 80, 'active', '', 1, NULL, NULL, 0),
		         (8, 1, 1, 'sso-ha.example', 80, 'active', 'https://idp.internal', 2, NULL, NULL, 0),
		         (9, 1, 1, 'dns-standalone.example', 80, 'active', '', NULL, NULL, 1, 1),
		         (10, 1, 1, 'dns-explicit.example', 80, 'active', '', NULL, '192.0.2.53', 1, 1),
		         (11, 1, 1, 'dns-unused.example', 80, 'active', '', NULL, NULL, 1, 0),
		         (12, 1, 1, 'dns-ha.example', 80, 'active', '', NULL, NULL, 2, 1)`,
		`INSERT INTO settings (` + "`key`" + `, value) VALUES ('failover.auto_enabled', '1')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	e := &Evaluator{RouteSvc: nopResyncer{&routes.Service{DB: db}}}
	for _, q := range []string{
		`UPDATE caddy_nodes SET current_routes=13 WHERE id=1`,
		`UPDATE caddy_nodes SET max_routes=1 WHERE id=2`,
		`INSERT INTO route_node_assignments (route_id,node_id) VALUES (1,1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	e.tryAutoFailover(t.Context(), db, 1)
	var src, dst, moved, assigned, pending int
	if err := db.QueryRow(`SELECT
		(SELECT current_routes FROM caddy_nodes WHERE id=1),
		(SELECT current_routes FROM caddy_nodes WHERE id=2),
		(SELECT COUNT(*) FROM routes WHERE caddy_node_id=2),
		(SELECT node_id FROM route_node_assignments WHERE route_id=1),
		(SELECT COUNT(*) FROM node_push_pending)`).Scan(&src, &dst, &moved, &assigned, &pending); err != nil ||
		src != 12 || dst != 1 || moved != 1 || assigned != 2 || pending != 2 {
		t.Fatalf("src=%d dst=%d moved=%d assignment=%d markers=%d err=%v", src, dst, moved, assigned, pending, err)
	}
	if _, err := db.Exec("UPDATE caddy_nodes SET max_routes=1000 WHERE id=2"); err != nil {
		t.Fatal(err)
	}
	// Destination node per route: with the sibling's tunnel off, then on.
	// Routes that need no tunnel there move either way.
	want := map[int][2]int{
		1: {2, 2}, 7: {2, 2}, 10: {2, 2}, 11: {2, 2},
		2: {1, 1}, 4: {1, 1}, 5: {1, 1}, 6: {1, 1}, 9: {1, 1},
		3: {1, 2}, 8: {1, 2}, 12: {1, 2}, 13: {1, 1},
	}
	for tunnel := range 2 {
		for _, q := range []string{
			`UPDATE routes SET caddy_node_id = 1`,
			fmt.Sprintf(`UPDATE caddy_nodes SET tunnel_enabled = %d WHERE id = 2`, tunnel),
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		e.tryAutoFailover(context.Background(), db, 1)
		for id, w := range want {
			var got int
			if err := db.QueryRow(`SELECT caddy_node_id FROM routes WHERE id = ?`, id).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != w[tunnel] {
				t.Errorf("tunnel_enabled=%d: route %d on node %d, want %d", tunnel, id, got, w[tunnel])
			}
		}
	}
	// Route 9's resolver is only on the source. An internal pool makes
	// it unnecessary, but cannot replace route 6's missing SSO peer.
	if _, err := db.Exec(`INSERT INTO route_upstreams (route_id, host, port, enabled) VALUES
		(6, '10.0.0.8', 80, 1), (9, '10.0.0.8', 80, 0)`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		change string
		move   bool
	}{
		{"UPDATE routes SET upstream_external = 0 WHERE id = 9", false},
		{"UPDATE route_upstreams SET enabled = 1 WHERE route_id = 9", true},
		{"UPDATE routes SET upstream_external = 1 WHERE id = 9", false},
		{"UPDATE routes SET upstream_external = 0 WHERE id = 9", true},
	} {
		if _, err := db.Exec(tc.change); err != nil {
			t.Fatal(err)
		}
		movable, err := FailoverMovableRoutes(t.Context(), db, 1, 2)
		if err != nil || movable[9] != tc.move || movable[6] {
			t.Fatalf("%s: movable=%v err=%v", tc.change, movable, err)
		}
	}
	e.tryAutoFailover(t.Context(), db, 1)
	var node int
	if err := db.QueryRow("SELECT caddy_node_id FROM routes WHERE id = 9").Scan(&node); err != nil || node != 2 {
		t.Fatalf("pooled route on node %d, err=%v", node, err)
	}
	for _, q := range []string{
		`INSERT INTO users (id,email,password_hash,role) VALUES (1,'ops@example.org','x','super_admin')`,
		`INSERT INTO clients (id,user_id,display_name) VALUES (1,1,'operator')`,
		`UPDATE routes SET via_wg_peer_id=7 WHERE id=5`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for restricted := range 2 {
		if _, err := db.Exec("UPDATE users SET is_restricted=? WHERE id=1", restricted); err != nil {
			t.Fatal(err)
		}
		movable, err := FailoverMovableRoutes(t.Context(), db, 1, 2)
		if err != nil || movable[5] != (restricted == 0) {
			t.Fatalf("restricted=%d movable=%v err=%v", restricted, movable, err)
		}
	}
}
