package handlers

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// openResellerAPIDB adds plans/services/routes on top of the scope schema so the
// service-delete and plan-access guards can be exercised end-to-end.
//
// user 1 = reseller-admin (reseller 7); clients 100/101 owned by reseller 7,
// client 200 by reseller 9. plan 1 = global, plan 7 = reseller 7, plan 9 =
// reseller 9. service 10 -> client 100 (own), service 20 -> client 200 (foreign).
func openResellerAPIDB(t *testing.T) *sql.DB {
	t.Helper()
	prevDriver := store.Driver()
	t.Cleanup(func() { store.SetDriver(prevDriver) })
	db, err := store.Open(context.Background(), "sqlite3", ":memory:", time.Second)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	for _, s := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, reseller_id INTEGER, is_restricted INTEGER DEFAULT 0, role TEXT DEFAULT 'admin')`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, user_id INTEGER, display_name TEXT, reseller_id INTEGER)`,
		`CREATE TABLE admin_client_scope (admin_user_id INTEGER, client_id INTEGER)`,
		`CREATE TABLE plans (id INTEGER PRIMARY KEY, reseller_id INTEGER)`,
		`CREATE TABLE services (id INTEGER PRIMARY KEY, client_id INTEGER)`,
		`CREATE TABLE routes (id INTEGER PRIMARY KEY, service_id INTEGER REFERENCES services(id) ON DELETE CASCADE)`,
		`CREATE TABLE stream_routes (id INTEGER PRIMARY KEY, service_id INTEGER REFERENCES services(id) ON DELETE CASCADE)`,
		`CREATE TABLE resellers (id INTEGER PRIMARY KEY, status TEXT)`,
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
	}
}

func deleteServiceAsReseller(h *APIHandlers, id string) int {
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/services/"+id, nil)
	caller := &middleware.APICaller{UserID: 1, Role: "admin"} // reseller 7
	req = req.WithContext(middleware.ContextWithAPICaller(req.Context(), caller))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", id)
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	rr := httptest.NewRecorder()
	h.ServiceDelete(rr, req)
	return rr.Code
}

// TestServiceDeleteRejectsForeignTenant ensures a reseller-admin key cannot
// delete a service belonging to another tenant.
func TestServiceDeleteRejectsForeignTenant(t *testing.T) {
	db := openResellerAPIDB(t)
	h := newResellerAPIHandlers(db)

	if code := deleteServiceAsReseller(h, "20"); code != http.StatusForbidden {
		t.Fatalf("foreign service delete must be 403, got %d", code)
	}
	// The foreign service must still exist.
	var n int
	db.QueryRow("SELECT COUNT(*) FROM services WHERE id=20").Scan(&n)
	if n != 1 {
		t.Fatalf("foreign service was deleted (count=%d)", n)
	}
	// Own service deletes fine.
	if code := deleteServiceAsReseller(h, "10"); code != http.StatusOK {
		t.Fatalf("own service delete must be 200, got %d", code)
	}
}

func TestServiceDeleteRejectsDependentProxies(t *testing.T) {
	for _, table := range []string{"routes", "stream_routes"} {
		t.Run(table, func(t *testing.T) {
			db := openResellerAPIDB(t)
			h := newResellerAPIHandlers(db)
			if _, err := db.Exec("INSERT INTO " + table + " (id, service_id) VALUES (1, 10)"); err != nil {
				t.Fatal(err)
			}

			if code := deleteServiceAsReseller(h, "10"); code != http.StatusConflict {
				t.Fatalf("delete with dependent proxies: got %d, want 409", code)
			}
			var n int
			if err := db.QueryRow("SELECT COUNT(*) FROM " + table + " WHERE service_id = 10").Scan(&n); err != nil || n != 1 {
				t.Fatalf("dependent proxy must remain: count=%d, err=%v", n, err)
			}

			if _, err := db.Exec("DELETE FROM " + table + " WHERE service_id = 10"); err != nil {
				t.Fatal(err)
			}
			if code := deleteServiceAsReseller(h, "10"); code != http.StatusOK {
				t.Fatalf("delete after removing dependent proxy: got %d, want 200", code)
			}
			if code := deleteServiceAsReseller(h, "10"); code != http.StatusNotFound {
				t.Fatalf("delete missing service: got %d, want 404", code)
			}
		})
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

	// A pre-existing platform-direct self-client is repaired to the reseller.
	res, _ := db.Exec("INSERT INTO clients (user_id, display_name, reseller_id) VALUES (71, 'x', NULL)")
	existing, _ := res.LastInsertId()
	got, err := ensureAdminClient(ctx, db, 71, 7)
	if err != nil || got != existing {
		t.Fatalf("ensureAdminClient existing: id=%d err=%v", got, err)
	}
	db.QueryRow("SELECT reseller_id FROM clients WHERE id=?", existing).Scan(&rid)
	if !rid.Valid || rid.Int64 != 7 {
		t.Fatalf("existing self-client not repaired, reseller_id = %v", rid)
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
