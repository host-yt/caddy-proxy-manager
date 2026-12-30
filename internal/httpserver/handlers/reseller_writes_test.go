package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/reseller"
)

func packageExec(t *testing.T, db *sql.DB, stmt string, args ...any) {
	t.Helper()
	if _, err := db.Exec(stmt, args...); err != nil {
		t.Fatal(err)
	}
}

func packageHandlers(t *testing.T) (*AdminHandlers, *auth.Session) {
	t.Helper()
	db := mtlsTLSEditDB(t)
	for _, stmt := range []string{
		"INSERT INTO reseller_plans (id,name) VALUES (9,'small')",
		"INSERT INTO reseller_plan_node_groups (reseller_plan_id,node_group_id) VALUES (9,1)",
		"INSERT INTO resellers (id,name,slug,status,reseller_plan_id,can_create_plans) VALUES (7,'team','team','active',9,1)",
		"UPDATE clients SET reseller_id=7 WHERE id=1",
		"INSERT INTO users (id,email,password_hash,role,reseller_id) VALUES (2,'admin@example.org','x','admin',7)",
		"INSERT INTO users (id,email,password_hash,role,is_restricted) VALUES (3,'limited@example.org','x','admin',1)",
		"INSERT INTO admin_client_scope (admin_user_id,client_id) VALUES (3,1)",
	} {
		packageExec(t, db, stmt)
	}
	h := editFormHandlers(t, db)
	h.AdminScope = adminscope.New(h.DB)
	h.Resellers = reseller.New(h.DB)
	h.Routes.Layer4ModuleAvailable = true
	return h, &auth.Session{UserID: 2, Role: "admin", ResellerID: 7}
}

func packagePost(handler http.HandlerFunc, sess *auth.Session, id string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/admin/", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", id)
	ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rc)
	rec := httptest.NewRecorder()
	handler(rec, req.WithContext(middleware.ContextWithSession(ctx, sess)))
	return rec
}

func TestPackagePlanEdits(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	var grants int
	if err := db.QueryRow(`SELECT COUNT(*) FROM reseller_plan_features f JOIN reseller_plans p
		ON p.id=f.reseller_plan_id WHERE p.name='Unlimited' AND f.feature='egress'`).Scan(&grants); err != nil || grants != 1 {
		t.Fatalf("Unlimited egress grants=%d err=%v", grants, err)
	}
	form := url.Values{
		"name": {"tenant"}, "max_ports": {"5"}, "max_domains": {"2"},
		"node_group_id": {"1"}, "allow_egress_ip": {"1"},
	}
	save := func(handler http.HandlerFunc, id string, refuse bool) {
		t.Helper()
		loc := packagePost(handler, sess, id, form).Header().Get("Location")
		if loc == "" || strings.Contains(loc, "err=") != refuse {
			t.Fatalf("expected refusal=%v, got %s", refuse, loc)
		}
	}
	save(h.PlansCreate, "", true)
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'egress')")
	save(h.PlansCreate, "", false)
	var id int64
	if err := db.QueryRow("SELECT id FROM plans WHERE allow_egress_ip=1 AND name='tenant'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	plan := strconv.FormatInt(id, 10)
	packageExec(t, db, "DELETE FROM reseller_plan_features WHERE reseller_plan_id=9")
	packageExec(t, db, "UPDATE plans SET allow_egress_ip=0 WHERE id=?", id)
	save(h.PlansUpdate, plan, true)
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'egress')")
	save(h.PlansUpdate, plan, false)

	packageExec(t, db, "UPDATE services SET plan_id=? WHERE id=1", id)
	packageExec(t, db, "UPDATE clients SET reseller_id=NULL WHERE id=1")
	form.Set("wg_key_rotation_days", "1")
	save(h.PlansUpdate, plan, true)
	save(h.PlansDelete, plan, true)
	var rotation int
	if err := db.QueryRow("SELECT COALESCE(wg_key_rotation_days,0) FROM plans WHERE id=?", id).Scan(&rotation); err != nil || rotation != 0 {
		t.Fatalf("rotation=%d err=%v", rotation, err)
	}
}

func TestPackageAPIRoutes(t *testing.T) {
	h, _ := packageHandlers(t)
	api := newResellerAPIHandlers(h.DB())
	api.Routes = h.Routes
	caller := &middleware.APICaller{UserID: 2, Role: "admin"}
	write := func(handler http.HandlerFunc, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/routes", strings.NewReader(body))
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", "7")
		ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rc)
		rec := httptest.NewRecorder()
		handler(rec, req.WithContext(middleware.ContextWithAPICaller(ctx, caller)))
		if rec.Code != want {
			t.Fatalf("want %d, got %d: %s", want, rec.Code, rec.Body.String())
		}
	}
	const create = `{"service_id":1,"domain":"new.example","upstream_port":10002}`
	write(api.RouteCreate, create, http.StatusForbidden)
	caller = &middleware.APICaller{UserID: 1, Role: "client"}
	write(api.RouteCreate, create, http.StatusForbidden)
	caller = &middleware.APICaller{UserID: 3, Role: "admin"}
	write(api.RouteCreate, create, http.StatusForbidden)
	caller = &middleware.APICaller{UserID: 2, Role: "admin"}
	write(api.RouteUpdate, `{"websocket":false}`, http.StatusOK)
	write(api.RouteUpdate, `{"websocket":true}`, http.StatusForbidden)
	packageExec(t, h.DB(), "INSERT INTO reseller_plan_features VALUES (9,'ssl'),(9,'websocket')")
	write(api.RouteCreate, create, http.StatusCreated)
	write(api.RouteUpdate, `{"websocket":true}`, http.StatusOK)

	// No path grant. Only the ordinary prefix already covers /api-v2.
	packageExec(t, h.DB(), "UPDATE plans SET path_routing_enabled=1 WHERE id=1")
	packageExec(t, h.DB(), "UPDATE routes SET path_prefix='/api', upstream_external=1, strip_path_prefix=1 WHERE id=7")
	write(api.RouteUpdate, `{"path_prefix":"/api-v2"}`, http.StatusForbidden)
	packageExec(t, h.DB(), "UPDATE routes SET strip_path_prefix=0 WHERE id=7")
	write(api.RouteUpdate, `{"path_prefix":"/api-v2"}`, http.StatusOK)
}

func TestPackageProvisionRouteClaim(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE plans SET path_routing_enabled=1 WHERE id=1")
	fb := &FOSSBillingHandlers{DB: h.DB, AdminScope: h.AdminScope, Routes: h.Routes}
	caller := &middleware.APICaller{UserID: sess.UserID, Role: sess.Role}
	provision := func(want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/provisioning/route",
			strings.NewReader(`{"service_id":1,"domain":"locked.example","upstream_port":10002,"path_prefix":"/api"}`))
		rec := httptest.NewRecorder()
		fb.ProvisionRoute(rec, req.WithContext(middleware.ContextWithAPICaller(req.Context(), caller)))
		if rec.Code != want {
			t.Fatalf("provision: want %d, got %d: %s", want, rec.Code, rec.Body.String())
		}
	}
	provision(http.StatusForbidden)
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'path')")
	provision(http.StatusCreated)
	var id int64
	if err := db.QueryRow(`SELECT id FROM routes WHERE domain='locked.example' AND path_prefix='/api'
		AND domain_verified=0 AND LENGTH(verify_token)=32`).Scan(&id); err != nil {
		t.Fatalf("pending claim: %v", err)
	}

	// The package allows path routing, but the verified root already belongs to route 7.
	root := ""
	if _, err := h.Routes.UpdateRoute(t.Context(), 1, id, routes.UpdateInput{PathPrefix: &root}); !errors.Is(err, routes.ErrDomainTaken) {
		t.Fatalf("move to verified root: %v", err)
	}
}

func TestPackageNpmImportClaims(t *testing.T) {
	h, sess := packageHandlers(t)
	req := httptest.NewRequest(http.MethodPost, "/admin/tools/npm-import", nil)
	req = req.WithContext(middleware.ContextWithSession(req.Context(), sess))
	backup := npmBackup{
		ProxyHosts: []npmProxyHost{
			{DomainNames: []string{"app.example"}, ForwardHost: "10.9.9.9", ForwardPort: 8080, Enabled: 1},
		},
		RedirectionHosts: []npmRedirectHost{
			{DomainNames: []string{"old.example"}, ForwardDomainName: "new.example", SSLForced: true, Enabled: 1},
		},
	}
	result := h.runNpmImport(req, backup, false)
	if result.Skipped != 2 || result.Imported != 0 {
		t.Fatalf("import without grants: %+v", result)
	}
	packageExec(t, h.DB(), "INSERT INTO reseller_plan_features VALUES (9,'websocket'),(9,'ssl')")
	result = h.runNpmImport(req, backup, false)
	if result.Imported != 2 || len(result.Errors) != 0 {
		t.Fatalf("import with grants: %+v", result)
	}
	var pending int
	if err := h.DB().QueryRow(`SELECT COUNT(*) FROM routes WHERE tag='npm-import'
		AND domain_verified=0 AND LENGTH(verify_token)=32`).Scan(&pending); err != nil || pending != 2 {
		t.Fatalf("pending imports=%d err=%v", pending, err)
	}
}

func TestAdminServiceBillingReferenceRoundTrip(t *testing.T) {
	h, sess := packageHandlers(t)
	provision := fbProvisioner(t, h, &middleware.APICaller{UserID: 2, Role: "admin"})
	const ref = "  Order-42\t "
	id := provision(1, ref, http.StatusCreated)
	form := url.Values{
		"name": {"renamed"}, "client_id": {"1"}, "plan_id": {"1"},
		"backend_ip": {"192.0.2.19"}, "port_start": {"10000"}, "port_end": {"20000"},
		"external_reference": {ref},
	}
	rec := packagePost(h.ServicesUpdate, sess, strconv.FormatInt(id, 10), form)
	var name string
	if err := h.DB().QueryRow("SELECT name FROM services WHERE id=?", id).Scan(&name); err != nil || name != "renamed" {
		t.Fatalf("admin edit: name=%q err=%v response=%s", name, err, rec.Header().Get("Location"))
	}
	if retry := provision(1, ref, http.StatusOK); retry != id {
		t.Fatalf("retry after admin edit returned service %d, want %d", retry, id)
	}

	// Even an all-space reference is distinct from an empty reference.
	form.Set("backend_ip", "192.0.2.20")
	form.Set("external_reference", "  ")
	rec = packagePost(h.ServicesCreate, sess, "", form)
	var created int64
	if err := h.DB().QueryRow("SELECT id FROM services WHERE backend_ip='192.0.2.20'").Scan(&created); err != nil {
		t.Fatalf("admin create: %v response=%s", err, rec.Header().Get("Location"))
	}
	if retry := provision(1, "  ", http.StatusOK); retry != created {
		t.Fatalf("retry after admin create returned service %d, want %d", retry, created)
	}
}

func TestServiceMovePrunesPortalGroups(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "INSERT INTO clients (id,user_id,reseller_id) VALUES (2,2,7)")
	packageExec(t, db, "INSERT INTO access_groups (id,name,client_id) VALUES (1,'old',1),(2,'new',2),(3,'global',NULL)")
	packageExec(t, db, "INSERT INTO route_access_grants (route_id,group_id) VALUES (7,1),(7,2),(7,3)")
	packageExec(t, db, "UPDATE routes SET portal_protect=1 WHERE id=7")
	rec := packagePost(h.ServicesUpdate, sess, "1", url.Values{
		"name": {"svc"}, "client_id": {"2"}, "plan_id": {"1"},
		"backend_ip": {"10.9.9.9"}, "port_start": {"10000"}, "port_end": {"20000"},
	})
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM route_access_grants g JOIN routes r ON r.id=g.route_id
		JOIN services s ON s.id=r.service_id WHERE s.client_id=2 AND r.portal_protect=1 AND r.id=7 AND g.group_id IN (2,3)`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("retained grants=%d err=%v response=%s", n, err, rec.Header().Get("Location"))
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM route_access_grants WHERE group_id=1").Scan(&n); err != nil || n != 0 {
		t.Fatalf("old grants=%d err=%v", n, err)
	}
}

func TestAdminPlanPerPool(t *testing.T) {
	db := mtlsTLSEditDB(t)
	packageExec(t, db, "INSERT INTO node_groups (id,name) VALUES (2,'second')")
	first, err := ensureAdminPlan(context.Background(), db, 1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ensureAdminPlan(context.Background(), db, 2)
	if err != nil || first == second {
		t.Fatalf("pool plans %d and %d err=%v", first, second, err)
	}
	if again, err := ensureAdminPlan(context.Background(), db, 2); err != nil || again != second {
		t.Fatalf("second pool retry=%d err=%v", again, err)
	}
	var enabled int
	if err := db.QueryRow("SELECT COUNT(*) FROM plans WHERE id IN (?,?) AND external_proxy_enabled=1", first, second).Scan(&enabled); err != nil || enabled != 2 {
		t.Fatalf("external-enabled admin plans=%d err=%v", enabled, err)
	}
}

func TestAdminPlanNamesMySQL(t *testing.T) {
	db := openTestDBHandlers(t)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	db.SetMaxOpenConns(1)
	packageExec(t, db, "CREATE TEMPORARY TABLE services (client_id BIGINT, plan_id BIGINT)")
	packageExec(t, db, "CREATE TEMPORARY TABLE clients (id BIGINT, reseller_id BIGINT)")
	packageExec(t, db, "CREATE TEMPORARY TABLE plans (id BIGINT PRIMARY KEY, name VARCHAR(128) UNIQUE, reseller_id BIGINT) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci")
	check := func(name string) error {
		t.Helper()
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackTx(tx)
		if _, err := tx.Exec("INSERT INTO plans VALUES (1,?,7)", name); err != nil {
			t.Fatal(err)
		}
		return checkResellerPlan(context.Background(), tx, 1, 7)
	}
	for _, name := range []string{
		"_admin-self", "_ADMIN-SELF", "_ádmin-self", "_ad\u00admin-self",
		"_ádmin-self-12", "_ÁD\u00adMIN-SELF-\u00ad12",
	} {
		if err := check(name); err == nil || err.Error() != "plan name is reserved" {
			t.Errorf("name %q: %v", name, err)
		}
	}

	// A nonnumeric suffix stays available even with a soft hyphen in the name.
	const allowed = "_ad\u00admin-self-team"
	if err := check(allowed); err != nil {
		t.Errorf("name %q: %v", allowed, err)
	}
}
