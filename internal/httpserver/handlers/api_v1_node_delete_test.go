package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

// Deleting a node that still carries a secondary copy of a route must first
// empty its Caddy config; if that fails the node stays managed.
func TestAPINodeDeleteClearsReplicaNode(t *testing.T) {
	db := mtlsTLSEditDB(t) // route 7, primary on node 1
	var loads atomic.Int32
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/load" {
			loads.Add(1)
		}
	}))
	defer caddy.Close()
	for _, s := range []string{
		`INSERT INTO caddy_nodes (id, name, api_url, public_hostname, node_group_id, max_routes, is_enabled, allow_unauthenticated_admin)
		   VALUES (2, 'down', 'http://127.0.0.1:1', 'down.example', 1, 10, 1, 1),
		          (3, 'up', '` + caddy.URL + `', 'up.example', 1, 10, 1, 1),
		          (4, 'idle', 'http://127.0.0.1:1', 'idle.example', 1, 10, 1, 1)`,
		`INSERT INTO route_node_assignments (route_id, node_id) VALUES (7, 2), (7, 3)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	logger := discardLoggerWP3()
	h := &APIHandlers{DB: func() *sql.DB { return db }, Logger: logger, Routes: &routes.Service{DB: db, Logger: logger}}
	del := func(id int) int {
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/"+strconv.Itoa(id), nil)
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", strconv.Itoa(id))
		ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
		ctx = middleware.ContextWithAPICaller(ctx, &middleware.APICaller{UserID: 1, Role: "super_admin"})
		rec := httptest.NewRecorder()
		h.NodeDelete(rec, req.WithContext(ctx))
		return rec.Code
	}
	exists := func(id int) bool {
		var n int
		_ = db.QueryRow("SELECT COUNT(*) FROM caddy_nodes WHERE id = ?", id).Scan(&n)
		return n == 1
	}

	if got := del(2); got != http.StatusConflict || !exists(2) {
		t.Errorf("unreachable replica node: status %d, kept=%v; want 409 and kept", got, exists(2))
	}
	if got := del(3); got != http.StatusOK || exists(3) || loads.Load() != 1 {
		t.Errorf("reachable replica node: status %d, kept=%v, loads=%d; want 200, deleted, one clear", got, exists(3), loads.Load())
	}
	if got := del(4); got != http.StatusOK || exists(4) {
		t.Errorf("node without routes: status %d, kept=%v; want 200 and deleted", got, exists(4))
	}
	if got := del(1); got != http.StatusConflict || !exists(1) {
		t.Errorf("primary node: status %d, kept=%v; want 409 and kept", got, exists(1))
	}
}
