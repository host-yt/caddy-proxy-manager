package routes

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestPushRouteIncremental_LoadsMTLSWithRoute(t *testing.T) {
	const host = "locked.example"
	type clientPolicy struct {
		Match      struct{ SNI []string }
		ClientAuth struct {
			Mode string
			CA   struct {
				TrustedCerts []string `json:"trusted_ca_certs"`
			}
		} `json:"client_authentication"`
	}
	for _, tc := range []struct {
		name   string
		status int
	}{
		{"load accepted", http.StatusOK},
		{"load rejected", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newPushTestDB(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/load" {
					t.Errorf("unexpected Caddy request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				var cfg struct {
					Apps struct {
						HTTP struct {
							Servers map[string]struct {
								StrictSNI bool           `json:"strict_sni_host"`
								Policies  []clientPolicy `json:"tls_connection_policies"`
							}
						}
					}
				}
				if err := json.Unmarshal(body, &cfg); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				server := cfg.Apps.HTTP.Servers["srv0"]
				if !server.StrictSNI || !slices.Contains(hostsInConfig(string(body)), host) {
					t.Error("full load must include the route and strict SNI")
				}
				if !slices.ContainsFunc(server.Policies, func(p clientPolicy) bool {
					return slices.Contains(p.Match.SNI, host) && p.ClientAuth.Mode == "require_and_verify" &&
						len(p.ClientAuth.CA.TrustedCerts) > 0
				}) {
					t.Error("full load must include a client-auth policy and trust anchor for the route's hostname")
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			nodeID := seedNodeAndRoute(t, db, srv.URL, host)
			caID := seedMTLSCA(t, db, mtlsTestCAPEM(t), "active")
			if _, err := db.Exec(`UPDATE routes SET status='dns_ok', ssl_enabled=1, require_client_cert=1, mtls_ca_id=?`, caID); err != nil {
				t.Fatal(err)
			}
			var routeID int64
			if err := db.QueryRow("SELECT id FROM routes WHERE domain = ?", host).Scan(&routeID); err != nil {
				t.Fatal(err)
			}

			svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), IncrementalPush: true}
			err := svc.pushRouteIncremental(context.Background(), nodeID, routeID, routeUpsert)
			wantApplied := tc.status == http.StatusOK
			if (err == nil) != wantApplied {
				t.Fatalf("push error = %v, want success = %v", err, wantApplied)
			}
			var pushed sql.NullString
			if err := db.QueryRow("SELECT last_pushed_at FROM routes WHERE id = ?", routeID).Scan(&pushed); err != nil {
				t.Fatal(err)
			}
			if pushed.Valid != wantApplied {
				t.Errorf("push recorded = %v, want %v", pushed.Valid, wantApplied)
			}
		})
	}
}
