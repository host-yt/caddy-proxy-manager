package alert

import (
	"context"
	"testing"
)

type nopResyncer struct{}

func (nopResyncer) Resync(context.Context, int64) error { return nil }

// A tunnel-backed route may only fail over to a sibling that holds the same
// client's peer; anything else would dial a peer address that, on the
// sibling, can belong to another tenant.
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
		         (5, 1, 1, 'foreign.example', 80, 'active', 6)`,
		`INSERT INTO settings (` + "`key`" + `, value) VALUES ('failover.auto_enabled', '1')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	e := &Evaluator{RouteSvc: nopResyncer{}}
	e.tryAutoFailover(context.Background(), db, 1)
	for id, want := range map[int]int{1: 2, 2: 1, 3: 2, 4: 1, 5: 1} {
		var got int
		if err := db.QueryRow(`SELECT caddy_node_id FROM routes WHERE id = ?`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("route %d on node %d, want %d", id, got, want)
		}
	}
}
