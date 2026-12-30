package handlers

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	_ "modernc.org/sqlite"
)

// openResellerAPIDB adds plans/services/routes on top of the scope schema so the
// service-delete and plan-access guards can be exercised end-to-end.
//
// user 1 = reseller-admin (reseller 7); clients 100/101 owned by reseller 7,
// client 200 by reseller 9. plan 1 = global, plan 7 = reseller 7, plan 9 =
// reseller 9. service 10 -> client 100 (own), service 20 -> client 200 (foreign).
func openResellerAPIDB(t *testing.T) *sql.DB {
	t.Helper()
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, s := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, reseller_id INTEGER, is_restricted INTEGER DEFAULT 0, role TEXT DEFAULT 'admin')`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, user_id INTEGER, display_name TEXT, reseller_id INTEGER)`,
		`CREATE TABLE admin_client_scope (admin_user_id INTEGER, client_id INTEGER)`,
		`CREATE TABLE plans (id INTEGER PRIMARY KEY, reseller_id INTEGER)`,
		`CREATE TABLE services (id INTEGER PRIMARY KEY, client_id INTEGER)`,
		`CREATE TABLE routes (id INTEGER PRIMARY KEY, service_id INTEGER, caddy_node_id INTEGER)`,
		`CREATE TABLE route_node_assignments (route_id INTEGER, node_id INTEGER)`,
		`CREATE TABLE stream_routes (id INTEGER PRIMARY KEY, service_id INTEGER, caddy_node_id INTEGER)`,
		`CREATE TABLE resellers (id INTEGER PRIMARY KEY, status TEXT, reseller_plan_id INTEGER, overselling_allowed INTEGER DEFAULT 0)`,
		`INSERT INTO resellers (id, status) VALUES (7, 'active'), (9, 'active')`,
		`INSERT INTO users (id, reseller_id) VALUES (1, 7)`,
		`INSERT INTO clients (id, user_id, reseller_id) VALUES (100, 50, 7), (101, 51, 7), (200, 60, 9)`,
		`INSERT INTO plans (id, reseller_id) VALUES (1, NULL), (7, 7), (9, 9)`,
		`INSERT INTO services (id, client_id) VALUES (10, 100), (20, 200)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	return db
}

func newResellerAPIHandlers(db *sql.DB) *APIHandlers {
	return &APIHandlers{
		DB:         func() *sql.DB { return db },
		AdminScope: adminscope.New(func() *sql.DB { return db }),
		Logger:     slog.Default(),
		Routes:     &routes.Service{DB: db, Logger: slog.Default()},
	}
}

// TestServiceDeleteRejectsForeignTenant is the Codex-flagged regression: a
// reseller-admin key must not delete a service belonging to another tenant.
func TestServiceDeleteRejectsForeignTenant(t *testing.T) {
	db := openResellerAPIDB(t)
	h := newResellerAPIHandlers(db)
	caller := &middleware.APICaller{UserID: 1, Role: "admin"} // reseller 7

	del := func(id string) int {
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/services/"+id, nil)
		req = req.WithContext(middleware.ContextWithAPICaller(req.Context(), caller))
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", id)
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
		rr := httptest.NewRecorder()
		h.ServiceDelete(rr, req)
		return rr.Code
	}

	if code := del("20"); code != http.StatusForbidden {
		t.Fatalf("foreign service delete must be 403, got %d", code)
	}
	// The foreign service must still exist.
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM services WHERE id=20").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("foreign service was deleted (count=%d)", n)
	}
	// Own service deletes fine.
	if code := del("10"); code != http.StatusOK {
		t.Fatalf("own service delete must be 200, got %d", code)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM services WHERE id=10") != 0 {
		t.Fatal("own service still exists after deletion")
	}
}

// TestAPIPlanAccessible covers the service-create plan-scope guard.
func TestAPIPlanAccessible(t *testing.T) {
	db := openResellerAPIDB(t)
	h := newResellerAPIHandlers(db)
	ctx := context.Background()
	reseller := &middleware.APICaller{UserID: 1, Role: "admin"} // reseller 7

	if !h.apiPlanAccessible(ctx, reseller, 1) {
		t.Error("global plan 1 must be accessible")
	}
	if !h.apiPlanAccessible(ctx, reseller, 7) {
		t.Error("own reseller plan 7 must be accessible")
	}
	if h.apiPlanAccessible(ctx, reseller, 9) {
		t.Error("foreign reseller plan 9 must be denied")
	}
	// Unrestricted admin (super_admin) may use any plan.
	super := &middleware.APICaller{UserID: 1, Role: "super_admin"}
	if !h.apiPlanAccessible(ctx, super, 9) {
		t.Error("super_admin must reach any plan")
	}
}

// Exercise the client provisioning step in isolation from a resource write.
func ensureAdminClient(ctx context.Context, db *sql.DB, userID, resellerID int64) (int64, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx)
	id, err := ensureAdminClientTx(ctx, tx, userID, resellerID)
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// TestEnsureAdminClientStampsReseller covers finding 3: a reseller-admin's
// self-client must carry reseller_id so self-provisioned hosts stay in scope.
func TestEnsureAdminClientStampsReseller(t *testing.T) {
	db := openResellerAPIDB(t)
	ctx := context.Background()

	// New self-client for a fresh reseller-admin user (id 70, reseller 7).
	id, err := ensureAdminClient(ctx, db, 70, 7)
	if err != nil {
		t.Fatalf("ensureAdminClient: %v", err)
	}
	var rid sql.NullInt64
	db.QueryRow("SELECT reseller_id FROM clients WHERE id=?", id).Scan(&rid)
	if !rid.Valid || rid.Int64 != 7 {
		t.Fatalf("new self-client reseller_id = %v, want 7", rid)
	}

	if got, err := ensureAdminClient(ctx, db, 70, 7); err != nil || got != id {
		t.Fatalf("reuse owned self-client: id=%d err=%v, want %d", got, err, id)
	}
}

// An existing self-client owned by another tenant (moved or released by a
// super admin) is refused and never re-owned to the caller's tenant.
func TestEnsureAdminClientPreservesOwnership(t *testing.T) {
	db := openResellerAPIDB(t)
	ctx := context.Background()
	if _, err := db.Exec("INSERT INTO clients (id, user_id, reseller_id) VALUES (300, 71, NULL)"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		userID, caller int64
		clientID       int64
		owner          sql.NullInt64
	}{
		{"moved to another reseller", 60, 7, 200, sql.NullInt64{Int64: 9, Valid: true}},
		{"released to platform", 71, 7, 300, sql.NullInt64{}},
		{"caller released, client still reseller-owned", 50, 0, 100, sql.NullInt64{Int64: 7, Valid: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if id, err := ensureAdminClient(ctx, db, tc.userID, tc.caller); !errors.Is(err, errSelfClientOutOfScope) || id != 0 {
				t.Errorf("id=%d err=%v, want errSelfClientOutOfScope", id, err)
			}
			var owner sql.NullInt64
			if err := db.QueryRow("SELECT reseller_id FROM clients WHERE id=?", tc.clientID).Scan(&owner); err != nil {
				t.Fatal(err)
			}
			if owner != tc.owner {
				t.Errorf("owner = %v, want %v (must not be rewritten)", owner, tc.owner)
			}
		})
	}
	// Platform admin with a platform-direct self-client keeps working.
	if id, err := ensureAdminClient(ctx, db, 71, 0); err != nil || id != 300 {
		t.Errorf("platform self-client: id=%d err=%v", id, err)
	}
}

// TestResellerAPIRequiresSuperAdmin: reseller management matches the panel's
// super_admin gate; an unrestricted plain admin key is refused.
func TestResellerAPIRequiresSuperAdmin(t *testing.T) {
	h := &APIHandlers{} // nil Resellers -> 503 once the role gate passes
	for role, want := range map[string]int{
		"admin":       http.StatusForbidden,
		"reseller":    http.StatusForbidden,
		"super_admin": http.StatusServiceUnavailable,
		"api":         http.StatusServiceUnavailable,
	} {
		for name, fn := range map[string]http.HandlerFunc{
			"list": h.ResellersList, "create": h.ResellerCreate,
			"plans": h.ResellerPlansList, "plan-create": h.ResellerPlanCreate,
		} {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req = req.WithContext(middleware.ContextWithAPICaller(req.Context(), &middleware.APICaller{UserID: 1, Role: role}))
			rr := httptest.NewRecorder()
			fn(rr, req)
			if rr.Code != want {
				t.Errorf("%s %s: got %d, want %d", role, name, rr.Code, want)
			}
		}
	}
}

// ensureAdminPlan must never adopt a reseller-authored plan that squats the
// internal name: its settings (SSL off, ...) would apply to platform hosts.
func TestEnsureAdminPlanIgnoresResellerOwnedName(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, s := range []string{
		`CREATE TABLE plans (id INTEGER PRIMARY KEY, name TEXT, kind TEXT, max_domains INTEGER,
		   max_ports INTEGER, ssl_enabled INTEGER, path_routing_enabled INTEGER, wildcard_enabled INTEGER,
		   websocket_enabled INTEGER, external_proxy_enabled INTEGER, node_group_id INTEGER, reseller_id INTEGER)`,
		`INSERT INTO plans (id, name, kind, ssl_enabled, node_group_id, reseller_id)
		   VALUES (50, '` + internalAdminPlanName + `', 'npm', 0, 1, 7)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	id, err := ensureAdminPlan(context.Background(), db, 1)
	if err != nil {
		t.Fatal(err)
	}
	if id == 50 {
		t.Fatal("adopted the reseller-owned plan")
	}
}
