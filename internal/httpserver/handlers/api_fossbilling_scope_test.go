package handlers

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"

	_ "modernc.org/sqlite"
)

// fbScopeDB: admin 2 is restricted and assigned client 10; service 5 belongs to
// client 10, service 6 to a different tenant (client 99).
func fbScopeDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, s := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, reseller_id INTEGER, is_restricted INTEGER DEFAULT 0, role TEXT DEFAULT 'admin')`,
		`CREATE TABLE admin_client_scope (admin_user_id INTEGER, client_id INTEGER)`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, reseller_id INTEGER)`,
		`CREATE TABLE services (id INTEGER PRIMARY KEY, client_id INTEGER)`,
		`CREATE TABLE routes (id INTEGER PRIMARY KEY, service_id INTEGER, caddy_node_id INTEGER)`,
		`CREATE TABLE route_node_assignments (route_id INTEGER, node_id INTEGER)`,
		`CREATE TABLE stream_routes (id INTEGER PRIMARY KEY, service_id INTEGER, caddy_node_id INTEGER)`,
		`INSERT INTO users (id, reseller_id, is_restricted) VALUES (1, NULL, 0), (2, NULL, 1)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (2, 10)`,
		`INSERT INTO clients (id, reseller_id) VALUES (10, NULL), (99, NULL)`,
		`INSERT INTO services (id, client_id) VALUES (5, 10), (6, 99)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	return db
}

// withChi attaches a chi route context so chi.URLParam works off-router.
func withChi(ctx context.Context, rctx *chi.Context) context.Context {
	return context.WithValue(ctx, chi.RouteCtxKey, rctx)
}

func stringReader(s string) io.Reader { return strings.NewReader(s) }

// TestFOSSBillingDeleteServiceScope: a restricted key may not delete another
// tenant's service, but may still delete its own.
func TestFOSSBillingDeleteServiceScope(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db := fbScopeDB(t)
	h := &FOSSBillingHandlers{
		DB:         func() *sql.DB { return db },
		AdminScope: adminscope.New(func() *sql.DB { return db }),
		Routes:     &routes.Service{DB: db, Logger: slog.Default()},
	}

	cases := []struct {
		name       string
		svcID      string
		caller     *middleware.APICaller
		wantStatus int
	}{
		{"restricted key foreign service denied", "6", &middleware.APICaller{UserID: 2, Role: "admin", Scopes: []string{"admin:write"}}, http.StatusForbidden},
		{"restricted key own service allowed", "5", &middleware.APICaller{UserID: 2, Role: "admin", Scopes: []string{"admin:write"}}, http.StatusOK},
		{"unrestricted key any service allowed", "6", &middleware.APICaller{UserID: 1, Role: "admin"}, http.StatusOK},
		{"missing service denied for restricted key", "1234", &middleware.APICaller{UserID: 2, Role: "admin"}, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodDelete, "/api/v1/provisioning/service/"+tc.svcID, nil)
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", tc.svcID)
			ctx := middleware.ContextWithAPICaller(req.Context(), tc.caller)
			req = req.WithContext(withChi(ctx, rctx))
			rw := httptest.NewRecorder()
			h.DeleteService(rw, req)
			if rw.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", rw.Code, tc.wantStatus, rw.Body.String())
			}
		})
	}
}

// TestFOSSBillingSuspendAndProvisionScope covers the other three entry points.
func TestFOSSBillingSuspendAndProvisionScope(t *testing.T) {
	db := fbScopeDB(t)
	h := &FOSSBillingHandlers{
		DB:         func() *sql.DB { return db },
		AdminScope: adminscope.New(func() *sql.DB { return db }),
	}
	restricted := &middleware.APICaller{UserID: 2, Role: "admin", Scopes: []string{"admin:write"}}

	// Suspend of a foreign service.
	req := httptest.NewRequest(http.MethodPut, "/api/v1/provisioning/service/6/suspend", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "6")
	req = req.WithContext(withChi(middleware.ContextWithAPICaller(req.Context(), restricted), rctx))
	rw := httptest.NewRecorder()
	h.SuspendService(rw, req)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("suspend foreign: status = %d, want 403", rw.Code)
	}

	// ProvisionService for a foreign client.
	body := `{"client_id":99,"name":"x","backend_ip":"203.0.113.5","plan_id":1,"port_start":1,"port_end":2}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/provisioning/service", stringReader(body))
	req = req.WithContext(middleware.ContextWithAPICaller(req.Context(), restricted))
	rw = httptest.NewRecorder()
	h.ProvisionService(rw, req)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("provision foreign client: status = %d, want 403 (body %s)", rw.Code, rw.Body.String())
	}

	// ProvisionClient creates a tenant - restricted keys must never reach it.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/provisioning/client", stringReader(`{"email":"a@b.c","name":"n"}`))
	req = req.WithContext(middleware.ContextWithAPICaller(req.Context(), restricted))
	rw = httptest.NewRecorder()
	h.ProvisionClient(rw, req)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("provision client: status = %d, want 403 (body %s)", rw.Code, rw.Body.String())
	}
}

func TestRouteCreateRejectsForeignTunnelForAdminKeys(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'b@b.c', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 2, 'other')`,
		`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip, status)
		   VALUES (2, 1, 'other', '100.96.0.7', 'active')`,
		`UPDATE services SET backend_ip = '::ffff:100.96.0.7' WHERE id = 1`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	getDB := func() *sql.DB { return db }
	svc := &routes.Service{DB: db, Logger: slog.Default()}
	api := &APIHandlers{DB: getDB, Routes: svc}
	fb := &FOSSBillingHandlers{DB: getDB, Routes: svc}
	for path, handler := range map[string]http.HandlerFunc{
		"/api/v1/routes":             api.RouteCreate,
		"/api/v1/provisioning/route": fb.ProvisionRoute,
	} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(
			`{"service_id":1,"domain":"new.example","upstream_port":10002}`))
		ctx := middleware.ContextWithAPICaller(req.Context(), &middleware.APICaller{UserID: 1, Role: "super_admin"})
		rec := httptest.NewRecorder()
		handler(rec, req.WithContext(ctx))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "upstream target is not allowed") {
			t.Errorf("%s: got %d %s", path, rec.Code, rec.Body.String())
		}
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM routes WHERE domain = 'new.example'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("refused route count = %d, err = %v", n, err)
	}
}

func TestScopedProvisionRouteNeedsProof(t *testing.T) {
	db := mtlsTLSEditDB(t)
	if _, err := db.Exec(`INSERT INTO users (id, email, password_hash, role, is_restricted)
		VALUES (2, 'admin@example.org', 'x', 'admin', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (2, 1)"); err != nil {
		t.Fatal(err)
	}
	h := &FOSSBillingHandlers{
		DB:         func() *sql.DB { return db },
		AdminScope: adminscope.New(func() *sql.DB { return db }),
		Routes:     &routes.Service{DB: db, Logger: discardLoggerWP3(), BgCtx: cancelledCtxWP3()},
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/provisioning/route",
		strings.NewReader(`{"service_id":1,"domain":"pending.example","upstream_port":10002}`))
	caller := &middleware.APICaller{UserID: 2, Role: "admin"}
	rec := httptest.NewRecorder()
	h.ProvisionRoute(rec, req.WithContext(middleware.ContextWithAPICaller(req.Context(), caller)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("provision: %d %s", rec.Code, rec.Body.String())
	}
	var pending int
	if err := db.QueryRow(`SELECT COUNT(*) FROM routes WHERE domain='pending.example'
		AND domain_verified=0 AND LENGTH(verify_token)=32`).Scan(&pending); err != nil || pending != 1 {
		t.Fatalf("pending=%d err=%v", pending, err)
	}
}
