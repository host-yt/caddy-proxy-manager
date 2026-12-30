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
	movable, err := FailoverMovableRoutes(t.Context(), db, 1, 1, []int64{1, 7, 10})
	if err != nil || !movable[1] || movable[7] || movable[10] {
		t.Fatalf("one remaining slot: %v, err=%v", movable, err)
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

	for _, q := range []string{
		`UPDATE routes SET caddy_node_id = 1`,
		`UPDATE caddy_nodes SET current_routes=1, max_routes=2 WHERE id=2`,
		`INSERT INTO route_node_assignments (route_id,node_id) VALUES (12,2)`,
		`INSERT INTO caddy_nodes (id,name,api_url,node_group_id,is_enabled,health_status,approved_at,max_routes)
		 VALUES (3,'plain','http://n3',1,1,'healthy',CURRENT_TIMESTAMP,1)`,
		`PRAGMA query_only=ON`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	movable, err = FailoverMovableRoutes(t.Context(), db, 1, 1, []int64{3, 7, 8, 10, 12})
	if err != nil || !movable[3] || !movable[7] || movable[8] || movable[10] || !movable[12] {
		t.Fatalf("HA, plain and warm placements: %v, err=%v", movable, err)
	}
}
