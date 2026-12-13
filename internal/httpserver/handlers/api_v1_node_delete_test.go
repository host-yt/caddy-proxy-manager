package handlers

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestNodeDeletePreservesRouteAssignments(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", ":memory:?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	for _, stmt := range []string{
		`CREATE TABLE caddy_nodes (id INTEGER PRIMARY KEY)`,
		`CREATE TABLE routes (id INTEGER PRIMARY KEY, caddy_node_id INTEGER REFERENCES caddy_nodes(id), status TEXT)`,
		`CREATE TABLE route_node_assignments (
			route_id INTEGER REFERENCES routes(id) ON DELETE CASCADE,
			node_id INTEGER REFERENCES caddy_nodes(id) ON DELETE CASCADE,
			PRIMARY KEY (route_id, node_id))`,
		`CREATE TABLE node_push_pending (node_id INTEGER REFERENCES caddy_nodes(id) ON DELETE CASCADE)`,
		`CREATE TABLE audit_log (user_id INTEGER, actor_type TEXT, action TEXT, entity TEXT, entity_id TEXT, ip TEXT, user_agent TEXT, meta TEXT)`,
		`INSERT INTO caddy_nodes VALUES (1), (2), (3), (4), (5)`,
		`INSERT INTO routes VALUES (10, 1, 'active'), (20, 4, 'disabled')`,
		`INSERT INTO route_node_assignments VALUES (10, 2), (20, 5)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}

	h := &APIHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default()}
	for _, tc := range []struct {
		name string
		id   int
		want int
	}{
		{"primary", 1, http.StatusConflict},
		{"secondary only", 2, http.StatusConflict},
		{"unassigned", 3, http.StatusOK},
		{"disabled primary", 4, http.StatusConflict},
		{"disabled secondary", 5, http.StatusConflict},
		{"missing", 99, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/v1/nodes/%d", tc.id), nil)
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", fmt.Sprint(tc.id))
			ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
			ctx = middleware.ContextWithAPICaller(ctx, &middleware.APICaller{UserID: 5, Role: "super_admin"})
			rr := httptest.NewRecorder()
			h.NodeDelete(rr, req.WithContext(ctx))
			if rr.Code != tc.want {
				t.Fatalf("delete returned %d, want %d: %s", rr.Code, tc.want, rr.Body.String())
			}

			var exists bool
			if err := db.QueryRow("SELECT EXISTS (SELECT 1 FROM caddy_nodes WHERE id=?)", tc.id).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if exists != (tc.want == http.StatusConflict) {
				t.Fatalf("node existence after delete = %t", exists)
			}
		})
	}
	var replicas int
	if err := db.QueryRow("SELECT COUNT(*) FROM route_node_assignments").Scan(&replicas); err != nil || replicas != 2 {
		t.Fatalf("secondary assignments after delete = %d, err = %v", replicas, err)
	}
}
