package routes

import (
	"context"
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
	for _, tc := range []struct{ name, update string }{
		{"require_client_cert", "require_client_cert = 1"},
		{"tls_pq_only", "tls_pq_only = 1"},
		{"portal_path", "portal_protect = 1, path_prefix = '/team-a'"},
		{"portal_root", "portal_protect = 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newPushTestDB(t)
			var (
				mu      sync.Mutex
				calls   []string
				routeID int64
			)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				calls = append(calls, r.Method+" "+r.URL.Path)
				mu.Unlock()
				if r.Method == http.MethodGet {
					if tc.name == "portal_root" {
						_, _ = fmt.Fprintf(w, `[{"@id":"route_%d","match":[{"host":["secure.example"]}]},
							{"@id":"route_99","match":[{"host":["secure.example"],"path":["/hpg-portal/2fa*"]}]}]`, routeID)
						return
					}
					_, _ = io.WriteString(w, "[]") // empty route array: no clash, not present
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			nodeID := seedNodeAndRoute(t, db, "http://"+srv.Listener.Addr().String(), "secure.example")
			if _, err := db.Exec("UPDATE routes SET " + tc.update + " WHERE domain = 'secure.example'"); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRow("SELECT id FROM routes WHERE domain = 'secure.example'").Scan(&routeID); err != nil {
				t.Fatal(err)
			}
			srv.Start()
			if tc.name == "portal_root" {
				if _, err := db.Exec(`INSERT INTO routes (id, service_id, caddy_node_id, domain, path_prefix, upstream_port, status, domain_verified)
					VALUES (99, 1, ?, 'secure.example', '/hpg-portal/2fa', 8080, 'active', 1)`, nodeID); err != nil {
					t.Fatal(err)
				}
			}
			svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), IncrementalPush: true}
			if tc.name == "portal_path" || tc.name == "portal_root" {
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
