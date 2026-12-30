package routes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestManualCertActivationLoadsLinkedCertificate(t *testing.T) {
	db := newPushTestDB(t)
	var loaded atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/load" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			return
		}
		var cfg map[string]any
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			t.Error(err)
			return
		}
		_, ok := lookupConfigPath(cfg, "apps/tls/certificates/load_pem")
		loaded.Store(ok)
	}))
	defer srv.Close()
	node := seedNodeAndRoute(t, db, srv.URL, "manual.example")
	svc := &Service{DB: db, Logger: slog.Default(), IncrementalPush: true,
		DecryptSecret: func(string) (string, error) { return "key", nil }}
	var route int64
	if err := db.QueryRow("UPDATE routes SET ssl_enabled=1, status='pending_dns' RETURNING id").Scan(&route); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO manual_certs (route_id, cert_pem, key_pem_enc, chain_pem, sans, not_before, not_after)
		VALUES (?, 'leaf', 'enc', 'chain', '[]', CURRENT_TIMESTAMP, datetime('now','+1 year'))`, route); err != nil {
		t.Fatal(err)
	}
	if certs, err := svc.buildManualCertsForNode(t.Context(), node); err != nil || len(certs) != 0 {
		t.Fatalf("pending: got %d certificates, err=%v", len(certs), err)
	}
	if _, err := db.Exec("UPDATE routes SET status='dns_ok'"); err != nil {
		t.Fatal(err)
	}
	if err := svc.pushRouteIncremental(t.Context(), node, route, routeUpsert); err != nil {
		t.Fatal(err)
	}
	if !loaded.Load() {
		t.Fatal("activated certificate missing from full configuration")
	}
}

func TestManualCertReadFailureStopsPublication(t *testing.T) {
	for _, failure := range []string{"query", "scan", "iteration", "iteration_last", "decrypt"} {
		t.Run(failure, func(t *testing.T) {
			db := newPushTestDB(t)
			srv, loads := countingNode(t, http.StatusOK)
			node := seedNodeAndRoute(t, db, srv.URL, "manual.example")
			if _, err := db.Exec("UPDATE routes SET ssl_enabled=1"); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`CREATE TEMP TABLE manual_certs AS
				SELECT 1 AS id, id AS route_id, 'leaf' AS cert_pem, '' AS chain_pem, 'first' AS key_pem_enc FROM routes
				UNION ALL SELECT 2, id, 'leaf', '', 'second' FROM routes`); err != nil {
				t.Fatal(err)
			}
			if failure == "query" {
				if _, err := db.Exec("ALTER TABLE temp.manual_certs RENAME COLUMN cert_pem TO unavailable"); err != nil {
					t.Fatal(err)
				}
			}
			if failure == "scan" {
				if _, err := db.Exec("UPDATE temp.manual_certs SET cert_pem=NULL WHERE id=2"); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var decryptions int
			svc := &Service{DB: db, Logger: slog.Default(), DecryptSecret: func(enc string) (string, error) {
				decryptions++
				if failure == "iteration" || (failure == "iteration_last" && enc == "second") {
					cancel()
				}
				if failure == "decrypt" && enc == "second" {
					return "", errors.New("unavailable")
				}
				return "key", nil
			}}
			err := svc.pushNodeConfig(ctx, node)
			if !errors.Is(err, errSnapshotRead) || !strings.Contains(err.Error(), "manual certs") || loads.Load() != 0 {
				t.Fatalf("err=%v, loads=%d", err, loads.Load())
			}
			if failure == "iteration" && decryptions != 1 {
				t.Fatalf("decrypted %d keys, want only the first", decryptions)
			}
			if (failure == "iteration" || failure == "iteration_last") && !errors.Is(err, context.Canceled) {
				t.Fatalf("expected snapshot error to wrap context cancellation, got %v", err)
			}
		})
	}
}

func TestManualCertReadFailureDuringDNSRevalidation(t *testing.T) {
	db := newPushTestDB(t)
	node := newPoisonNode(t)
	nodeID := seedNodeAndRoute(t, db, node.srv.URL, "192.0.2.1")
	var routeID int64
	if _, err := db.Exec("UPDATE caddy_nodes SET public_ip='192.0.2.1'"); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("UPDATE routes SET ssl_enabled=1 RETURNING id").Scan(&routeID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO manual_certs (route_id, cert_pem, key_pem_enc, chain_pem, sans, not_before, not_after)
		VALUES (?, 'leaf', 'enc', '', '[]', CURRENT_TIMESTAMP, datetime('now','+1 year'))`, routeID); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), IncrementalPush: true,
		DecryptSecret: func(string) (string, error) { return "", errors.New("unavailable") }}
	if err := svc.VerifyDNS(t.Context(), 0, routeID); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := db.QueryRow("SELECT status FROM routes WHERE id=?", routeID).Scan(&status); err != nil || status != "dns_ok" || node.tries.Load() != 0 {
		t.Fatalf("after revalidation: status=%q loads=%d err=%v", status, node.tries.Load(), err)
	}
	// HostsRetry schedules a full push after VerifyDNS returns.
	svc.DecryptSecret = func(string) (string, error) { return "key", nil }
	if err := svc.pushNodeConfig(t.Context(), nodeID); err != nil {
		t.Fatal(err)
	}
	body := node.lastLoad()
	if !strings.Contains(body, fmt.Sprintf(`"@id":"route_%d"`, routeID)) ||
		!strings.Contains(body, `"load_pem":[{"certificate":"leaf","key":"key"}]`) {
		t.Fatal("full push lost the revalidated route or its certificate")
	}
}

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
		{name: "portal_standalone", portal: true},
		{name: "portal_slash", portal: true, prefix: "/"},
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
