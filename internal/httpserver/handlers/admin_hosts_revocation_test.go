package handlers

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

// Disabling a host or rotating its bearer must reach every node serving it,
// not only the anchor: a replica left on the old config keeps the host live or
// keeps accepting the revoked bearer. (Bulk disable: admin_hosts_bulk_push_test.go.)
func TestHostRevocationQueuesEveryServingNode(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		handler    func(*AdminHandlers, http.ResponseWriter, *http.Request)
	}{
		{"toggle", "/admin/hosts/7/toggle", (*AdminHandlers).HostsToggle},
		{"rotate", "/admin/hosts/7/regenerate-secret", (*AdminHandlers).HostsRegenerateSecret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := mtlsTLSEditDB(t)
			for _, s := range []string{
				`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, max_routes, current_routes,
				   is_enabled, health_status, approved_at)
				   VALUES (2, 'edge2', 'http://127.0.0.1:1', 'edge2.example', 1, 10, 1, 1, 'healthy', CURRENT_TIMESTAMP),
				          (3, 'edge3', 'http://127.0.0.1:1', 'edge3.example', 1, 10, 0, 1, 'healthy', CURRENT_TIMESTAMP)`,
				`INSERT INTO route_node_assignments (route_id, node_id) VALUES (7, 1), (7, 2)`,
				`UPDATE routes SET upstream_external = 1, proxy_secret_enc = 'old' WHERE id = 7`,
			} {
				if _, err := db.Exec(s); err != nil {
					t.Fatalf("seed %q: %v", s, err)
				}
			}
			// A live background context lets the durable marker be written; the
			// long debounce keeps the queued pushes from firing during the test.
			bg, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			h := &AdminHandlers{
				DB:     func() *sql.DB { return db },
				Logger: logger,
				Routes: &routes.Service{DB: db, Logger: logger, BgCtx: bg, PushDebounceMs: 600000,
					EncryptSecret: func(string) (string, error) { return "new", nil }},
			}
			req := httptest.NewRequest(http.MethodPost, tc.path, nil)
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", "7")
			ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
			ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: 1, Role: "super_admin"})
			rec := httptest.NewRecorder()
			tc.handler(h, rec, req.WithContext(ctx))
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("status = %d, want 303", rec.Code)
			}

			// Both markers can appear before the immediate anchor resync writes
			// to SQLite. Wait for its final retry update against the offline node
			// before checking the full queue and tearing down the database.
			var settled bool
			for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(25 * time.Millisecond) {
				if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM node_push_pending WHERE node_id = 1 AND attempts > 0)`).Scan(&settled); err != nil {
					t.Fatal(err)
				}
				if settled {
					break
				}
			}
			if !settled {
				t.Error("anchor resync did not record a retry")
			}
			want := []int64{1, 2}
			got := queuedPushNodes(t, db)
			if !slices.Equal(got, want) {
				t.Errorf("queued nodes = %v, want anchor 1 and replica 2 only", got)
			}
		})
	}
}

func queuedPushNodes(t *testing.T, db *sql.DB) []int64 {
	t.Helper()
	rows, err := db.Query(`SELECT node_id FROM node_push_pending ORDER BY node_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return ids
}
