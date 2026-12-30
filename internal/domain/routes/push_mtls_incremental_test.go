package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// TLS policies and host-level portal routes live outside the per-route @id
// surface and must be installed with the application route.
func TestPushRouteIncremental_HostPoliciesUseFullLoad(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		clientCert, pqOnly, portal bool
		prefix                     string
	}{
		{name: "require_client_cert", clientCert: true},
		{name: "tls_pq_only", pqOnly: true},
		{name: "portal_path", portal: true, prefix: "/team-a"},
		{name: "portal_root", portal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newPushTestDB(t)
			var (
				mu    sync.Mutex
				calls []string
			)
			nodeRoutes := []map[string]any{}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				calls = append(calls, r.Method+" "+r.URL.Path)
				mu.Unlock()
				if r.Method == http.MethodGet {
					w.Header().Set("Content-Type", "application/json")
					if err := json.NewEncoder(w).Encode(nodeRoutes); err != nil {
						t.Errorf("encode node routes: %v", err)
					}
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			nodeID := seedNodeAndRoute(t, db, "http://"+srv.Listener.Addr().String(), "secure.example")
			if _, err := db.Exec(`UPDATE routes SET require_client_cert = ?, tls_pq_only = ?, portal_protect = ?, path_prefix = ?
				WHERE domain = 'secure.example'`, tc.clientCert, tc.pqOnly, tc.portal, tc.prefix); err != nil {
				t.Fatal(err)
			}
			var routeID int64
			if err := db.QueryRow("SELECT id FROM routes WHERE domain = 'secure.example'").Scan(&routeID); err != nil {
				t.Fatal(err)
			}
			if tc.name == "portal_root" {
				nodeRoutes = []map[string]any{
					{"@id": fmt.Sprintf("route_%d", routeID), "match": []any{map[string]any{"host": []string{"secure.example"}}}},
					{"@id": "route_99", "match": []any{map[string]any{"host": []string{"secure.example"}, "path": []string{"/hpg-portal/2fa*"}}}},
				}
				if _, err := db.Exec(`INSERT INTO routes (id, service_id, caddy_node_id, domain, path_prefix, upstream_port, status, domain_verified)
					VALUES (99, 1, ?, 'secure.example', '/hpg-portal/2fa', 8080, 'active', 1)`, nodeID); err != nil {
					t.Fatal(err)
				}
			}
			srv.Start()
			svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), IncrementalPush: true}
			if tc.portal {
				svc.PanelInternalHost, svc.PanelInternalPort = "panel", 8080
				if _, err := db.Exec("INSERT INTO access_groups (id, name) VALUES (1, 'team-a')"); err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec("INSERT INTO route_access_grants (route_id, group_id) VALUES (?, 1)", routeID); err != nil {
					t.Fatal(err)
				}
			}
			if err := svc.pushRouteIncremental(context.Background(), nodeID, routeID, routeUpsert); err != nil {
				t.Fatalf("push: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			loaded := false
			for _, c := range calls {
				if c == "POST /load" {
					loaded = true
				}
			}
			if !loaded {
				t.Errorf("no full /load; node saw only %v", calls)
			}
		})
	}
}
