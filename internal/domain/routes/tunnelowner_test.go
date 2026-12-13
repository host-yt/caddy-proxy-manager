package routes

import (
	"context"
	"log/slog"
	"slices"
	"testing"
)

// A self-service (npm) client may edit its service backend_ip; pointing it at
// another client's tunnel peer on the node must not compile, in any spelling.
// The client's own peer and an admin override stay untouched, and so does a
// route whose enabled pool replaces that backend with permitted targets.
func TestBuildSkipsForeignTunnelBackend(t *testing.T) {
	db := lifecycleDB(t) // service 1 (client 1) with routes 10 active, 11 disabled, 12 pending
	for _, q := range []string{
		`UPDATE plans SET kind = 'npm' WHERE id = 1`,
		`INSERT INTO customer_wg_peer (client_id, node_id, name, pubkey, assigned_ip, status) VALUES
		   (2, 1, 'foreign', 'pk-f', '100.96.0.3', 'active'), (1, 1, 'own', 'pk-o', '100.96.0.4', 'active')`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id, status)
		   VALUES (2, 1, 'own', '100.96.0.4', 10000, 20000, 1, 1, 'active')`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme, ssl_enabled, status, kind, domain_verified)
		   VALUES (20, 2, 1, 'own.example', 10001, 'http', 0, 'active', 'proxy', 1),
		          (21, 1, 1, 'override.example', 10002, 'http', 0, 'active', 'proxy', 1),
		          (22, 1, 1, 'pool.example', 10003, 'http', 0, 'active', 'proxy', 1),
		          (23, 1, 1, 'foreign-pool.example', 10004, 'http', 0, 'active', 'proxy', 1),
		          (24, 1, 1, 'disabled-pool.example', 10005, 'http', 0, 'active', 'proxy', 1)`,
		`UPDATE routes SET backend_ip_override = '10.0.0.8' WHERE id = 21`,
		`INSERT INTO route_upstreams (route_id, host, port, weight, enabled) VALUES
		   (22, '10.0.0.9', 80, 1, 1), (23, '10.0.0.9', 80, 1, 1), (23, '100.96.0.3', 80, 1, 1),
		   (24, '10.0.0.9', 80, 1, 0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	for _, backend := range []string{"100.96.0.3", "::ffff:100.96.0.3"} {
		if _, err := db.Exec(`UPDATE services SET backend_ip = ? WHERE id = 1`, backend); err != nil {
			t.Fatal(err)
		}
		_, ids, err := svc.buildRoutesForNode(context.Background(), 1)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(ids, 10) || slices.Contains(ids, 23) || slices.Contains(ids, 24) {
			t.Errorf("backend %s: route on another client's tunnel compiled (%v)", backend, ids)
		}
		if !slices.Contains(ids, 20) || !slices.Contains(ids, 21) || !slices.Contains(ids, 22) {
			t.Errorf("backend %s: own-tunnel, overridden or pooled route dropped (%v)", backend, ids)
		}
	}
	foreign, err := ServiceBackendIsForeignTunnel(context.Background(), db, 1, 1, "::ffff:100.96.0.3")
	if err != nil || !foreign {
		t.Errorf("save-time check = %v %v, want foreign", foreign, err)
	}
	if own, err := ServiceBackendIsForeignTunnel(context.Background(), db, 1, 1, "100.96.0.4"); err != nil || own {
		t.Errorf("own tunnel flagged foreign: %v %v", own, err)
	}
}
