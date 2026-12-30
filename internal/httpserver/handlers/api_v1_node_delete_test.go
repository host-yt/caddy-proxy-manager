package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestNodeDeleteRefusesActiveAndPendingMigrations(t *testing.T) {
	db := handoffDB(t)
	packageExec(t, db, "DELETE FROM routes")
	admin, api := pushQueueHandlers(db), newResellerAPIHandlers(db)
	check := func(want string) {
		t.Helper()
		ctx := middleware.ContextWithAPICaller(t.Context(), &middleware.APICaller{UserID: 1, Role: "super_admin"})
		rec := httptest.NewRecorder()
		api.NodeDelete(rec, withNodeID(httptest.NewRequestWithContext(ctx, http.MethodDelete, "/", nil), "1"))
		loc := packagePost(admin.NodesDelete, platformSess, "1", nil).Header().Get("Location")
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), want) || !strings.Contains(loc, want) ||
			countRows(t, db, "SELECT COUNT(*) FROM caddy_nodes WHERE id=1 AND wg_public_key='source-key'") != 1 {
			t.Fatalf("API %d %s, admin %q", rec.Code, rec.Body.String(), loc)
		}
	}
	for _, phase := range []string{"planning", "handoff", "rollback", "restore", "cleanup"} {
		packageExec(t, db, "UPDATE caddy_nodes SET is_draining=1, migration_phase=? WHERE id=1", phase)
		check("pending")
	}
	packageExec(t, db, "UPDATE caddy_nodes SET is_draining=0, migration_phase=NULL WHERE id=1")
	unlock, err := routes.LockMigration(t.Context(), db, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	check("already")
}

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
		          (4, 'idle', 'http://127.0.0.1:1', 'idle.example', 1, 10, 1, 1),
		          (5, 'streams', '` + caddy.URL + `', 'streams.example', 1, 10, 1, 1)`,
		`INSERT INTO route_node_assignments (route_id, node_id) VALUES (7, 2), (7, 3), (7, 5)`,
		`INSERT INTO stream_routes (service_id, caddy_node_id, protocol, listen_port, upstream_port)
		   SELECT service_id, 5, 'tcp', 5000, 22 FROM routes WHERE id = 7`,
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
	// A stream still on the node blocks the delete (its FK has no cascade),
	// so the node's config must not be wiped first.
	if got := del(5); got != http.StatusConflict || !exists(5) || loads.Load() != 0 {
		t.Errorf("node with a stream: status %d, kept=%v, loads=%d; want 409, kept, no clear", got, exists(5), loads.Load())
	}
	if got := del(3); got != http.StatusOK || exists(3) || loads.Load() != 1 {
		t.Errorf("reachable replica node: status %d, kept=%v, loads=%d; want 200, deleted, one clear", got, exists(3), loads.Load())
	}
	if _, err := db.Exec(`INSERT INTO customer_wg_peer (id, node_id, client_id, name, assigned_ip)
	    VALUES (10, 4, 1, 'base', '100.96.0.4')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET via_wg_peer_id = 10 WHERE id = 7"); err != nil {
		t.Fatal(err)
	}
	if got := del(4); got != http.StatusConflict || !exists(4) {
		t.Errorf("bound peer on another node: status %d, kept=%v", got, exists(4))
	}
	if _, err := db.Exec("UPDATE routes SET via_wg_peer_id = NULL WHERE id = 7"); err != nil {
		t.Fatal(err)
	}
	if got := del(4); got != http.StatusOK || exists(4) {
		t.Errorf("node without routes: status %d, kept=%v; want 200 and deleted", got, exists(4))
	}
	if got := del(1); got != http.StatusConflict || !exists(1) {
		t.Errorf("primary node: status %d, kept=%v; want 409 and kept", got, exists(1))
	}
}
