package handlers

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/wgpeer"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
)

func TestNodeTunnelRotateInvalidatesBootstraps(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		name := "commit"
		if rollback {
			name = "rollback"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			db := mtlsTLSEditDB(t)
			h := editFormHandlers(t, db)
			var err error
			h.State, err = installstate.New(t.TempDir(), strings.Repeat("k", 32))
			if err != nil {
				t.Fatal(err)
			}
			enc, err := h.State.Encrypt("synthetic-peer-key")
			if err != nil {
				t.Fatal(err)
			}
			mustExec := func(query string, args ...any) {
				t.Helper()
				if _, err := db.Exec(query, args...); err != nil {
					t.Fatal(err)
				}
			}
			mustExec(`INSERT INTO caddy_nodes (id, name, api_url, node_group_id)
				VALUES (2, 'edge2', 'http://127.0.0.1:2', 1)`)
			mustExec(`UPDATE caddy_nodes SET tunnel_enabled=1, tunnel_pubkey='old-node-key',
				tunnel_endpoint='example.test:51821', tunnel_subnet='100.96.0.0/16'`)
			mustExec(`INSERT INTO customer_wg_peer
				(id, client_id, node_id, name, assigned_ip, peer_group_id, pubkey, server_privkey_e2)
				VALUES (1, 1, 1, 'direct', '100.96.0.2', NULL, 'direct-public', ?),
				       (2, 1, 1, 'ha', '100.96.0.3', 'group', 'ha-public', ?),
				       (3, 1, 2, 'ha', '100.96.0.3', 'group', 'ha-public', ?),
				       (4, 1, 2, 'unrelated', '100.96.0.4', NULL, 'unrelated-public', ?)`, enc, enc, enc, enc)
			svc := &wgpeer.Service{DB: db, Logger: h.Logger, Enc: h.State}
			issue := func(id int64) string {
				t.Helper()
				token, err := svc.ReissueBootstrap(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				return token
			}
			direct, ha, unrelated, consumed := issue(1), issue(3), issue(4), issue(1)
			mustExec(`UPDATE customer_wg_bootstrap SET consumed_at=NOW() WHERE token=?`, consumed)
			if rollback {
				// Fail during invalidation. The new node key must not commit,
				// and all old tokens must still be usable.
				mustExec(`CREATE TRIGGER fail_bootstrap_delete BEFORE DELETE ON customer_wg_bootstrap
					WHEN OLD.peer_id = 3 BEGIN SELECT RAISE(ABORT, 'test failure'); END`)
			}
			req := httptest.NewRequest(http.MethodPost, "/admin/nodes/1/tunnel/rotate", nil)
			route := chi.NewRouteContext()
			route.URLParams.Add("id", "1")
			h.NodeTunnelRotate(httptest.NewRecorder(), req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, route)))

			var key string
			if err := db.QueryRow(`SELECT tunnel_pubkey FROM caddy_nodes WHERE id=1`).Scan(&key); err != nil {
				t.Fatal(err)
			}
			if (key == "old-node-key") != rollback {
				t.Fatal("node key change did not match transaction outcome")
			}
			boot := &WGBootstrapHandler{Peers: svc, Logger: slog.Default()}
			redeem := func(token string, want int) {
				t.Helper()
				req := httptest.NewRequest(http.MethodGet, "/api/wg/bootstrap", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				rec := httptest.NewRecorder()
				boot.BootstrapConf(rec, req)
				if rec.Code != want {
					t.Fatalf("redemption returned HTTP %d, want %d", rec.Code, want)
				}
				if gotPrivateKey := strings.Contains(rec.Body.String(), "synthetic-peer-key"); gotPrivateKey != (want == http.StatusOK) {
					t.Fatal("response key disclosure did not match authorization")
				}
			}
			want := http.StatusForbidden
			if rollback {
				want = http.StatusOK
			}
			redeem(direct, want)
			redeem(ha, want)
			redeem(unrelated, http.StatusOK)
			redeem(consumed, http.StatusForbidden)
			var n int
			if err := db.QueryRow(`SELECT COUNT(*) FROM customer_wg_bootstrap WHERE token=?`, consumed).Scan(&n); err != nil || n != 1 {
				t.Fatalf("consumed token used for installer reruns was removed (count=%d, err=%v)", n, err)
			}
			if !rollback {
				redeem(issue(1), http.StatusOK)
				redeem(issue(3), http.StatusOK)
			}
		})
	}
}
