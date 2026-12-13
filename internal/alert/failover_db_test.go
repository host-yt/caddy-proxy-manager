package alert

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
)

func TestAutoFailoverRequiresDestinationTunnel(t *testing.T) {
	db := openAlertDB(t)
	loads := make(chan string, 1)
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/load" {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			select {
			case loads <- string(body):
			default:
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(node.Close)

	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES
		  (1, 'one@example.com', 'x', 'client'), (2, 'two@example.com', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (1, 1, 'one'), (2, 2, 'two')`,
		`INSERT INTO node_groups (id, name, mode) VALUES (1, 'edges', 'failover')`,
		`INSERT INTO plans (id, name, node_group_id) VALUES (1, 'basic', 1)`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		  VALUES (1, 1, 'svc', '192.0.2.20', 1, 65535, 1, 1)`,
		`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, is_enabled, health_status, approved_at)
		  VALUES (1, 'primary', 'http://127.0.0.1:1', 'primary.example.com', 1, 1, 'down', CURRENT_TIMESTAMP),
		         (2, 'standby', '` + node.URL + `', 'standby.example.com', 1, 1, 'healthy', CURRENT_TIMESTAMP)`,
		`INSERT INTO customer_wg_peer (id, client_id, node_id, peer_group_id, name, assigned_ip, status) VALUES
		  (1, 1, 1, NULL, 'standalone', '10.77.0.2', 'active'),
		  (2, 1, 1, 'ha', 'ha primary', '10.77.0.3', 'active'),
		  (3, 1, 2, 'ha', 'ha standby', '10.77.1.3', 'active'),
		  (4, 1, 1, 'rev', 'rev primary', '10.77.0.4', 'active'),
		  (5, 1, 2, 'rev', 'rev standby', '10.77.1.4', 'revoked'),
		  (6, 1, 1, 'wrong-owner', 'owner primary', '10.77.0.5', 'active'),
		  (7, 2, 2, 'wrong-owner', 'unrelated standby', '10.77.1.5', 'active')`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, ssl_enabled, status, domain_verified, via_wg_peer_id)
		  VALUES (1, 1, 1, 'ordinary.example.com', 8080, 0, 'active', 1, NULL),
		         (2, 1, 1, 'standalone.example.com', 8080, 0, 'active', 1, 1),
		         (3, 1, 1, 'ha.example.com', 8080, 0, 'active', 1, 2),
		         (4, 1, 1, 'revoked.example.com', 8080, 0, 'active', 1, 4),
		         (5, 1, 1, 'unrelated.example.com', 8080, 0, 'active', 1, 6)`,
		// A fan-out assignment alone must not authorize rendering.
		`INSERT INTO route_node_assignments (route_id, node_id) VALUES (2, 2), (4, 2), (5, 2)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := Evaluator{
		Cfg:      Config{AutoFailoverEnabled: true},
		Logger:   logger,
		RouteSvc: &routes.Service{DB: db, Logger: logger},
	}
	e.tryAutoFailover(context.Background(), db, 1)
	for i, want := range []int{2, 1, 2, 1, 1} {
		var got int
		if err := db.QueryRow("SELECT caddy_node_id FROM routes WHERE id = ?", i+1).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("route %d: node = %d, want %d", i+1, got, want)
		}
	}
	var audits int
	if err := db.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'node.failover.route_moved'").Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 2 {
		t.Errorf("audited moves = %d, want 2", audits)
	}
	select {
	case config := <-loads:
		for _, want := range []string{"ordinary.example.com", "ha.example.com", "10.77.1.3:8080"} {
			if !strings.Contains(config, want) {
				t.Errorf("standby config missing %s", want)
			}
		}
		for _, unwanted := range []string{"standalone.example.com", "revoked.example.com", "unrelated.example.com", "10.77.0.3:8080"} {
			if strings.Contains(config, unwanted) {
				t.Errorf("standby config contains %s", unwanted)
			}
		}
	default:
		t.Fatal("standby was not resynced")
	}
}
