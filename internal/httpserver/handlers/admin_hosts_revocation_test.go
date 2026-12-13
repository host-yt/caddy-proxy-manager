package handlers

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestHostRevocationQueuesEveryServingNode(t *testing.T) {
	for _, tc := range []struct {
		name, path, form, status, secret string
		handler                          func(*AdminHandlers, http.ResponseWriter, *http.Request)
	}{
		{"rotate", "/hosts/1/regenerate-secret", "", "active", "new-ciphertext", (*AdminHandlers).HostsRegenerateSecret},
		{"disable", "/hosts/1/toggle", "", "disabled", "old-ciphertext", (*AdminHandlers).HostsToggle},
		{"bulk disable", "/hosts/bulk", "action=disable&ids=1", "disabled", "old-ciphertext", (*AdminHandlers).HostsBulk},
	} {
		for _, failQueue := range []bool{false, true} {
			name := tc.name
			if failQueue {
				name += " rolls back if peer cannot be queued"
			}
			t.Run(name, func(t *testing.T) {
				prev := store.Driver()
				store.SetDriver("sqlite3")
				t.Cleanup(func() { store.SetDriver(prev) })
				db, err := sql.Open("sqlite", ":memory:")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { db.Close() })
				db.SetMaxOpenConns(1)
				schema := `CREATE TABLE routes (id INTEGER PRIMARY KEY, caddy_node_id INTEGER,
					status TEXT, upstream_external INTEGER, proxy_secret_enc TEXT, updated_at DATETIME);
					CREATE TABLE route_node_assignments (route_id INTEGER, node_id INTEGER);
					INSERT INTO routes VALUES (1, 10, 'active', 1, 'old-ciphertext', NULL);
					INSERT INTO route_node_assignments VALUES (1, 10), (1, 20), (2, 30);
					CREATE TABLE node_push_pending (node_id INTEGER PRIMARY KEY, seq INTEGER,
						pushed_seq INTEGER DEFAULT 0, requested_at DATETIME, next_attempt_at DATETIME);`
				if _, err := db.Exec(schema); err != nil {
					t.Fatal(err)
				}
				if failQueue {
					if _, err := db.Exec(`CREATE TRIGGER reject_peer BEFORE INSERT ON node_push_pending
						WHEN NEW.node_id = 20 BEGIN SELECT RAISE(ABORT, 'cannot queue peer'); END;`); err != nil {
						t.Fatal(err)
					}
				}
				// Stop delivery so the assertions measure durable scheduling independently
				// of the fast path, as if the panel stopped after committing the change.
				bg, cancel := context.WithCancel(context.Background())
				cancel()
				done := make(chan struct{})
				logger := slog.New(slog.NewTextHandler(io.Discard, nil))
				h := &AdminHandlers{
					DB: func() *sql.DB { return db }, Logger: logger,
					Routes: &routes.Service{DB: db, Logger: logger, BgCtx: bg,
						EncryptSecret: func(string) (string, error) { return "new-ciphertext", nil },
						AfterPush:     func(context.Context) { close(done) },
					},
				}
				router := chi.NewRouter()
				if tc.form != "" {
					router.Post("/hosts/bulk", func(w http.ResponseWriter, r *http.Request) { tc.handler(h, w, r) })
				} else {
					router.Post(strings.Replace(tc.path, "/1/", "/{id}/", 1), func(w http.ResponseWriter, r *http.Request) { tc.handler(h, w, r) })
				}
				req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.form))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 1, Role: "super_admin"}))
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				location, err := url.Parse(w.Header().Get("Location"))
				if err != nil || w.Code != http.StatusSeeOther {
					t.Fatalf("expected redirect, got %d: %v", w.Code, err)
				}
				wantStatus, wantSecret, wantCount := tc.status, tc.secret, 2
				if failQueue {
					wantStatus, wantSecret, wantCount = "active", "old-ciphertext", 0
				} else {
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Fatal("fast path did not finish")
					}
				}
				if queued := strings.Contains(strings.ToLower(location.Query().Get("flash")), "refresh queued"); queued == failQueue {
					t.Errorf("unexpected refresh claim: %s", location.RawQuery)
				}
				var status, secret string
				if err := db.QueryRow("SELECT status, proxy_secret_enc FROM routes WHERE id = 1").Scan(&status, &secret); err != nil {
					t.Fatal(err)
				}
				if status != wantStatus || secret != wantSecret {
					t.Errorf("unexpected stored state: status=%s, expected ciphertext=%t", status, secret == wantSecret)
				}
				var total, expected int
				if err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN node_id IN (10, 20)
					AND seq = 1 AND pushed_seq = 0 THEN 1 ELSE 0 END), 0) FROM node_push_pending`).Scan(&total, &expected); err != nil {
					t.Fatal(err)
				}
				if total != wantCount || expected != wantCount {
					t.Errorf("got %d markers (%d correct), want %d", total, expected, wantCount)
				}
			})
		}
	}
}
