package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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
		`CREATE TABLE services (id INTEGER PRIMARY KEY, client_id INTEGER, external_reference TEXT)`,
		`CREATE TABLE routes (id INTEGER PRIMARY KEY, service_id INTEGER, caddy_node_id INTEGER)`,
		`CREATE TABLE route_node_assignments (route_id INTEGER, node_id INTEGER)`,
		`CREATE TABLE stream_routes (id INTEGER PRIMARY KEY, service_id INTEGER, caddy_node_id INTEGER)`,
		`INSERT INTO users (id, reseller_id, is_restricted) VALUES (1, NULL, 0), (2, NULL, 1)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (2, 10)`,
		`INSERT INTO clients (id, reseller_id) VALUES (10, NULL), (99, NULL)`,
		`INSERT INTO services (id, client_id, external_reference) VALUES (5, 10, 'ref5'), (6, 99, 'ref6')`,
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

func fbProvisioner(t *testing.T, admin *AdminHandlers, caller *middleware.APICaller) func(int, string, int) int64 {
	t.Helper()
	h := &FOSSBillingHandlers{DB: admin.DB, AdminScope: admin.AdminScope}
	return func(client int, ref string, want int) int64 {
		t.Helper()
		body := fmt.Sprintf(`{"client_id":%d,"name":"subscription","backend_ip":"192.0.2.19",
			"plan_id":1,"port_start":10000,"port_end":20000,"external_ref":%q}`, client, ref)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/provisioning/service", strings.NewReader(body))
		rec := httptest.NewRecorder()
		h.ProvisionService(rec, req.WithContext(middleware.ContextWithAPICaller(req.Context(), caller)))
		if rec.Code != want {
			t.Fatalf("client %d ref %q: got %d, want %d, body %s", client, ref, rec.Code, want, rec.Body.String())
		}
		var result struct {
			ID    int64  `json:"service_id"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatalf("service response %s, err=%v", rec.Body.String(), err)
		}
		if want >= http.StatusBadRequest {
			if result.ID != 0 || result.Error == "" {
				t.Fatalf("unexpected error response %s", rec.Body.String())
			}
			if want == http.StatusConflict && !strings.Contains(result.Error, "terminated") {
				t.Fatalf("expected termination conflict, got %s", rec.Body.String())
			}
			return 0
		}
		if result.ID == 0 {
			t.Fatalf("missing service ID in %s", rec.Body.String())
		}
		return result.ID
	}
}

func TestFOSSBillingProvisionServiceRetries(t *testing.T) {
	admin, _ := packageHandlers(t)
	db := admin.DB()
	packageExec(t, db, "INSERT INTO clients (id,user_id,reseller_id) VALUES (2,2,7)")
	provision := fbProvisioner(t, admin, &middleware.APICaller{UserID: 2, Role: "admin"})

	first := provision(1, "order-42", http.StatusCreated)
	if retry := provision(1, "order-42", http.StatusOK); retry != first {
		t.Fatalf("retry returned service %d, want %d", retry, first)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM services WHERE client_id=1 AND external_reference='order-42'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("subscriptions after retry=%d err=%v", count, err)
	}
	if other := provision(2, "order-42", http.StatusCreated); other == first {
		t.Fatal("reference reused across clients")
	}
	// A stale ID can now belong to another client with the very same reference.
	h := &FOSSBillingHandlers{DB: admin.DB, Routes: admin.Routes}
	for method, handler := range map[string]http.HandlerFunc{http.MethodPut: h.SuspendService, http.MethodDelete: h.DeleteService} {
		for _, tc := range []struct {
			id    int64
			query string
		}{
			{first, "client_id=2&external_ref=order-42"}, {first, "external_ref=order-42"},
			{first, "client_id=1"}, {first, "client_id=1&external_ref=Order-42"},
			{1, "client_id=1&external_ref="}, {1, "client_id=1&external_ref=order-42"},
		} {
			rc := chi.NewRouteContext()
			rc.URLParams.Add("id", fmt.Sprint(tc.id))
			req := httptest.NewRequest(method, "/?"+tc.query, nil)
			ctx := middleware.ContextWithAPICaller(req.Context(), &middleware.APICaller{UserID: 1, Role: "super_admin"})
			rw := httptest.NewRecorder()
			handler(rw, req.WithContext(withChi(ctx, rc)))
			if rw.Code != http.StatusNotFound {
				t.Fatalf("%s %+v: %d %s", method, tc, rw.Code, rw.Body.String())
			}
		}
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM services WHERE id IN (1,?) AND status='active'", first).Scan(&count); err != nil || count != 2 {
		t.Fatalf("active subscriptions=%d err=%v", count, err)
	}
	upper := provision(1, "Order-42", http.StatusCreated)
	if upper == first || provision(1, "Order-42", http.StatusOK) != upper {
		t.Fatal("case-distinct references must retry independently")
	}
	provision(1, "", http.StatusBadRequest)
	provision(1, "  ", http.StatusBadRequest)
	// Older installations may already have more than one matching row.
	packageExec(t, db, "UPDATE services SET external_reference='order-42' WHERE id=?", upper)
	if retry := provision(1, "order-42", http.StatusOK); retry != first {
		t.Fatalf("retry with duplicates returned service %d, want %d", retry, first)
	}
}

func TestFOSSBillingAdapterAfterReferenceBackfill(t *testing.T) {
	admin, _ := packageHandlers(t)
	caller := &middleware.APICaller{UserID: 1, Role: "super_admin"}
	provision := fbProvisioner(t, admin, caller)
	id := provision(1, "original", http.StatusCreated)
	packageExec(t, admin.DB(), "UPDATE services SET external_reference = NULL WHERE id = ?", id)
	api := &APIHandlers{DB: admin.DB, Logger: admin.Logger}
	fb := &FOSSBillingHandlers{DB: admin.DB, Routes: admin.Routes}
	call := func(handler http.HandlerFunc, method, query, body string, want int) {
		t.Helper()
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", fmt.Sprint(id))
		req := httptest.NewRequest(method, "/"+query, strings.NewReader(body))
		rec := httptest.NewRecorder()
		handler(rec, req.WithContext(withChi(middleware.ContextWithAPICaller(req.Context(), caller), rc)))
		if rec.Code != want {
			t.Fatalf("%s %q: %d %s", method, query, rec.Code, rec.Body.String())
		}
	}
	call(fb.SuspendService, http.MethodPut, "", "", http.StatusNotFound)
	call(fb.DeleteService, http.MethodDelete, "", "", http.StatusNotFound)
	call(api.ServiceUpdate, http.MethodPatch, "", `{"external_reference":"Order+A & B"}`, http.StatusOK)
	if got := provision(1, "Order+A & B", http.StatusOK); got != id {
		t.Fatalf("retry after backfill returned %d, want %d", got, id)
	}
	const query = "?client_id=1&external_ref=Order%2BA+%26+B"
	call(fb.SuspendService, http.MethodPut, query, "", http.StatusOK)
	call(fb.DeleteService, http.MethodDelete, query, "", http.StatusOK)
}

func TestFOSSBillingProvisionServiceQuota(t *testing.T) {
	admin, _ := packageHandlers(t)
	db := admin.DB()
	// A platform key still consumes the client's reseller capacity. Client 1
	// already has one subscription, so client 2 takes the last slot.
	provision := fbProvisioner(t, admin, &middleware.APICaller{UserID: 1, Role: "super_admin"})
	packageExec(t, db, "INSERT INTO clients (id,user_id,reseller_id) VALUES (2,2,7)")
	packageExec(t, db, "UPDATE plans SET max_domains=3 WHERE id=1")
	packageExec(t, db, "UPDATE reseller_plans SET max_services_total=2, max_domains_total=6 WHERE id=9")
	// SQLite serializes writers itself. Check the order MySQL needs before
	// the first services read can fix the transaction's quota snapshot.
	var firstRead sync.Once
	setMTLSSQLHook(t, func(_ func(string) error, query string) error {
		if strings.Contains(query, "FROM resellers") || strings.Contains(query, "FROM services") {
			firstRead.Do(func() {
				if !strings.Contains(query, "FROM resellers") {
					t.Error("read services before locking the reseller")
				}
			})
		}
		return nil
	})
	first := provision(2, "last", http.StatusCreated)
	if retry := provision(2, "last", http.StatusOK); retry != first {
		t.Fatalf("retry at quota returned %d, want %d", retry, first)
	}
	provision(1, "new", http.StatusForbidden)
	packageExec(t, db, "UPDATE resellers SET overselling_allowed=1 WHERE id=7")
	provision(1, "new", http.StatusForbidden)

	packageExec(t, db, "UPDATE reseller_plans SET max_services_total=0 WHERE id=9")
	packageExec(t, db, "UPDATE resellers SET overselling_allowed=0 WHERE id=7")
	provision(1, "new", http.StatusForbidden)
	packageExec(t, db, "UPDATE resellers SET overselling_allowed=1 WHERE id=7")
	provision(1, "new", http.StatusCreated)
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM services").Scan(&count); err != nil || count != 3 {
		t.Fatalf("subscriptions after quota checks=%d err=%v", count, err)
	}
}

func testFBServiceReferences(t *testing.T, admin *AdminHandlers) {
	t.Helper()
	db := admin.DB()
	provision := fbProvisioner(t, admin, &middleware.APICaller{UserID: 1, Role: "super_admin"})
	ref := strings.Repeat("界", 128)
	first := provision(1, ref, http.StatusCreated)
	if retry := provision(1, ref, http.StatusOK); retry != first {
		t.Fatalf("128-character retry returned %d, want %d", retry, first)
	}
	tooLong := ref + "x"
	provision(1, tooLong, http.StatusBadRequest)
	provision(1, tooLong, http.StatusBadRequest)

	// Simulate older duplicate subscriptions with different lifecycle states.
	second := provision(1, "second", http.StatusCreated)
	packageExec(t, db, "UPDATE services SET external_reference=? WHERE id=?", ref, second)
	packageExec(t, db, "UPDATE services SET status='suspended' WHERE id=?", first)
	if retry := provision(1, ref, http.StatusOK); retry != second {
		t.Fatalf("preferred suspended service over active service %d", second)
	}
	packageExec(t, db, "UPDATE services SET status='terminated' WHERE id=?", first)
	if retry := provision(1, ref, http.StatusOK); retry != second {
		t.Fatalf("preferred terminated service over active service %d", second)
	}
	packageExec(t, db, "UPDATE services SET status='suspended' WHERE id=?", second)
	if retry := provision(1, ref, http.StatusOK); retry != second {
		t.Fatalf("suspended retry returned %d, want %d", retry, second)
	}
	packageExec(t, db, "UPDATE services SET status='terminated' WHERE id=?", second)
	provision(1, ref, http.StatusConflict)
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM services WHERE client_id=1 AND external_reference IN (?, ?)", ref, tooLong).Scan(&count); err != nil || count != 2 {
		t.Fatalf("subscriptions after retries=%d, want 2, err=%v", count, err)
	}
}

func TestFOSSBillingServiceReferencesSQLite(t *testing.T) {
	admin, _ := packageHandlers(t)
	testFBServiceReferences(t, admin)
}

func TestFOSSBillingExactReferenceMySQL(t *testing.T) {
	db := openTestDBHandlers(t)
	defer db.Close()
	db.SetMaxOpenConns(1)
	packageExec(t, db, "SET SESSION sql_mode=''")
	packageExec(t, db, "CREATE TEMPORARY TABLE clients (id BIGINT PRIMARY KEY, reseller_id BIGINT)")
	packageExec(t, db, "INSERT INTO clients VALUES (1,NULL)")
	packageExec(t, db, "CREATE TEMPORARY TABLE plans (id BIGINT PRIMARY KEY, reseller_id BIGINT, node_group_id BIGINT)")
	packageExec(t, db, "INSERT INTO plans VALUES (1,NULL,1)")
	packageExec(t, db, `CREATE TEMPORARY TABLE caddy_nodes (
		id BIGINT PRIMARY KEY, node_group_id BIGINT, public_ip TEXT, wg_ip TEXT,
		api_url TEXT, public_hostname TEXT, tunnel_subnet TEXT, tunnel_enabled INTEGER DEFAULT 0, approved_at DATETIME
	)`)
	packageExec(t, db, "CREATE TEMPORARY TABLE customer_wg_peer (node_id BIGINT, assigned_ip TEXT, client_id BIGINT)")
	packageExec(t, db, "CREATE TEMPORARY TABLE settings (`key` VARCHAR(128), value TEXT)")
	packageExec(t, db, `CREATE TEMPORARY TABLE audit_log (
		user_id BIGINT, actor_type TEXT, action TEXT, entity TEXT, entity_id TEXT, ip TEXT, user_agent TEXT, meta TEXT
	)`)
	packageExec(t, db, `CREATE TEMPORARY TABLE services (
		id BIGINT AUTO_INCREMENT PRIMARY KEY, client_id BIGINT, external_reference VARCHAR(128),
		name TEXT, backend_ip TEXT, allowed_port_start INT, allowed_port_end INT, plan_id BIGINT,
		node_group_id BIGINT, status ENUM('active','suspended','terminated') NOT NULL DEFAULT 'active'
	) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`)
	packageExec(t, db, "INSERT INTO services (id,client_id,external_reference) VALUES (1,1,'Order-A'),(2,1,'order-a'),(3,1,'order-a ')")
	testFBServiceReferences(t, &AdminHandlers{DB: func() *sql.DB { return db }})
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(tx)
	for ref, want := range map[string]int64{"Order-A": 1, "order-a": 2, "order-a ": 3} {
		if got, err := fbExistingService(context.Background(), tx, 1, ref); err != nil || got != want {
			t.Errorf("reference %q: got %d, want %d, err=%v", ref, got, want, err)
		}
	}
}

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
			client := map[string]string{"5": "10", "6": "99"}[tc.svcID]
			req := httptest.NewRequest(http.MethodDelete, "/api/v1/provisioning/service/"+tc.svcID+"?client_id="+client+"&external_ref=ref"+tc.svcID, nil)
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
	body := `{"client_id":99,"name":"x","backend_ip":"203.0.113.5","plan_id":1,"port_start":1,"port_end":2,"external_ref":"order"}`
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
