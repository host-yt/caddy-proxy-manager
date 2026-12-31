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
	"github.com/host-yt/caddy-proxy-manager/internal/quota"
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

func TestPackageCloneLimits(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	clone := func(actor *auth.Session, want int) {
		t.Helper()
		rec := packagePost(h.HostsClone, actor, "7", nil)
		var total, drafts int
		if err := db.QueryRow("SELECT COUNT(*), SUM(status='disabled' AND domain_verified=0) FROM routes").Scan(&total, &drafts); err != nil {
			t.Fatal(err)
		}
		if total != want+1 || drafts != want {
			t.Fatalf("total=%d drafts=%d want %d drafts, response %d %s", total, drafts, want, rec.Code, rec.Header().Get("Location"))
		}
	}
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'ssl'),(9,'websocket')")
	clone(&auth.Session{UserID: 3, Role: "admin", Restricted: true}, 0)
	packageExec(t, db, "UPDATE plans SET max_domains=1")
	clone(sess, 0)
	packageExec(t, db, "UPDATE plans SET max_domains=2")
	packageExec(t, db, "UPDATE reseller_plans SET max_domains_total=1 WHERE id=9")
	clone(sess, 0)
	packageExec(t, db, "UPDATE reseller_plans SET max_domains_total=2 WHERE id=9")
	clone(sess, 1)
	packageExec(t, db, "DELETE FROM routes WHERE id<>7")
	packageExec(t, db, "DELETE FROM reseller_plan_features WHERE reseller_plan_id=9")
	clone(sess, 0)
	clone(&auth.Session{UserID: 1, Role: "super_admin"}, 1)
}

func TestServiceResumeLeavesVerifiedCloneDisabled(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	ctx := context.Background()
	if err := h.Routes.SuspendService(ctx, 1); err != nil {
		t.Fatal(err)
	}
	rec := packagePost(h.HostsClone, &auth.Session{UserID: 1, Role: "super_admin"}, "7", nil)
	var draftID int64
	if err := db.QueryRow(`SELECT id FROM routes WHERE domain='clone-of-locked.example'
		AND status='disabled' AND domain_verified=0`).Scan(&draftID); err != nil {
		t.Fatalf("clone during suspension: %v, response %s", err, rec.Header().Get("Location"))
	}
	// Simulate successful TXT verification without contacting DNS.
	packageExec(t, db, "UPDATE routes SET domain_verified=1 WHERE id=?", draftID)
	if err := h.Routes.ResumeService(ctx, 1); err != nil {
		t.Fatal(err)
	}
	var source, draft string
	if err := db.QueryRow(`SELECT s.status, d.status FROM routes s JOIN routes d ON d.service_id=s.service_id
		WHERE s.id=7 AND d.id=? AND d.domain_verified=1 AND d.disabled_reason IS NULL`, draftID).Scan(&source, &draft); err != nil {
		t.Fatal(err)
	}
	if source != "active" || draft != "disabled" {
		t.Fatalf("after resume source=%s draft=%s, want active and disabled", source, draft)
	}
}

func TestCloneRejectsExpiringHost(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE routes SET expires_at='2099-01-01 00:00:00' WHERE id=7")
	rec := packagePost(h.HostsClone, &auth.Session{UserID: 1, Role: "super_admin"}, "7", nil)
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, "expiration+date") {
		t.Fatalf("expected expiration error, got %s", loc)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM routes").Scan(&count); err != nil || count != 1 {
		t.Fatalf("routes after refused clone=%d err=%v", count, err)
	}
}

func TestPackageCloneRejectsUnsafePaths(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'ssl'),(9,'websocket'),(9,'path')")
	for _, tc := range []struct{ prefix, sso, public string }{
		{"/{bad}", "/login", "/public"},
		{"/api", "/{bad}", "/public"},
		{"/api", "/login", "/{bad}"},
	} {
		packageExec(t, db, "UPDATE routes SET path_prefix=?, sso_paths=?, portal_public_paths=? WHERE id=7",
			tc.prefix, tc.sso, tc.public)
		rec := packagePost(h.HostsClone, sess, "7", nil)
		if loc := rec.Header().Get("Location"); !strings.Contains(loc, url.QueryEscape(routes.ErrUnsafePlaceholder.Error())) {
			t.Fatalf("expected placeholder error for %+v, got %s", tc, loc)
		}
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM routes").Scan(&count); err != nil || count != 1 {
			t.Fatalf("routes after refused clone=%d err=%v", count, err)
		}
	}
}

func TestCloneFiltersLegacyHeaders(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, `UPDATE routes SET custom_headers='{"x-Forwarded-FOR":"old","X-App":"keep"}' WHERE id=7`)
	rec := packagePost(h.HostsClone, &auth.Session{UserID: 1, Role: "super_admin"}, "7", nil)
	var headers string
	if err := db.QueryRow("SELECT custom_headers FROM routes WHERE id<>7").Scan(&headers); err != nil || headers != `{"X-App":"keep"}` {
		t.Fatalf("headers=%q err=%v response=%s", headers, err, rec.Header().Get("Location"))
	}
}

func TestCloneKeepsAccessPolicy(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, `INSERT INTO route_basic_auth_users (route_id, username, bcrypt_hash) VALUES (7,'alice','x')`)
	packageExec(t, db, `INSERT INTO mtls_path_rules (route_id, path_pattern, required_role_id) VALUES (7,'/admin/*',1)`)
	packageExec(t, db, `INSERT INTO route_location_rules (route_id, sort_order, path_glob, action) VALUES (7,1,'/private/*','block')`)
	rec := packagePost(h.HostsClone, &auth.Session{UserID: 1, Role: "super_admin"}, "7", nil)
	for _, table := range []string{"route_basic_auth_users", "mtls_path_rules", "route_location_rules"} {
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM " + table + " WHERE route_id<>7").Scan(&n); err != nil || n != 1 {
			t.Errorf("%s on clone=%d err=%v response=%s", table, n, err, rec.Header().Get("Location"))
		}
	}
}

func TestAdminCloneProofAndPort(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	admin := &auth.Session{UserID: 1, Role: "super_admin"}
	packageExec(t, db, "UPDATE services SET allowed_port_start=10001, allowed_port_end=10002")
	packageExec(t, db, "UPDATE routes SET verify_token='original', aliases='alias.example', aliases_verified='alias.example'")
	rec := packagePost(h.HostsClone, admin, "7", nil)
	var id int64
	var token string
	if err := db.QueryRow(`SELECT id, verify_token FROM routes WHERE status='disabled' AND domain_verified=0
		AND upstream_port=10002 AND COALESCE(aliases,'')='' AND COALESCE(aliases_verified,'')=''`).Scan(&id, &token); err != nil || len(token) != 32 {
		t.Fatalf("clone proof or allocation: %v, response %s", err, rec.Header().Get("Location"))
	}
	// A tag-only change must still be possible on the original.
	form := baseEditForm()
	form.Set("aliases", "alias.example")
	form.Set("tag", "original")
	rec = packagePost(h.HostsUpdate, admin, "7", form)
	var tag string
	if err := db.QueryRow("SELECT tag FROM routes WHERE id=7 AND upstream_port=10001 AND domain_verified=1").Scan(&tag); err != nil || tag != "original" {
		t.Fatalf("source edit: %v, response %s", err, rec.Header().Get("Location"))
	}
	draft := strconv.FormatInt(id, 10)
	form = baseEditForm()
	form.Set("port", "10002")
	form.Set("domain", "renamed.example")
	rec = packagePost(h.HostsUpdate, admin, draft, form)
	var renamed string
	if err := db.QueryRow(`SELECT verify_token FROM routes WHERE id=? AND domain='renamed.example'
		AND status='disabled' AND domain_verified=0`, id).Scan(&renamed); err != nil || renamed == token || renamed == "" {
		t.Fatalf("draft rename: %v, response %s", err, rec.Header().Get("Location"))
	}
	page := packagePost(h.HostsEdit, admin, draft, nil).Body.String()
	for _, want := range []string{"_hpg-verify.renamed.example", renamed, "Verify domain", "/admin/hosts/" + draft + "/retry"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing ownership proof detail %q", want)
		}
	}
	// Retry and save both repair a legacy draft without approving it.
	packageExec(t, db, "UPDATE routes SET verify_token='' WHERE id=?", id)
	rec = packagePost(h.HostsRetry, admin, draft, nil)
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/admin/hosts/"+draft+"/edit?err=") {
		t.Fatalf("missing proof redirect: %s", loc)
	}
	var retryToken string
	if err := db.QueryRow("SELECT verify_token FROM routes WHERE id=? AND domain_verified=0", id).Scan(&retryToken); err != nil || len(retryToken) != 32 {
		t.Fatalf("missing proof after retry: %v", err)
	}
	packageExec(t, db, "UPDATE routes SET verify_token='' WHERE id=?", id)
	packagePost(h.HostsUpdate, admin, draft, form)
	var repaired string
	if err := db.QueryRow("SELECT verify_token FROM routes WHERE id=? AND domain_verified=0 AND status='disabled'", id).Scan(&repaired); err != nil || repaired == "" {
		t.Fatalf("missing proof after save: %v", err)
	}
}

func TestAdminEditRechecksDraftPortReservation(t *testing.T) {
	db := mtlsTLSEditDB(t)
	// A clone reserves the requested port between the edit's preflight and
	// its service lock. The edit must not commit a second reservation.
	setMTLSSQLHook(t, func(exec func(string) error, query string) error {
		if strings.Contains(query, "SELECT allowed_port_start, allowed_port_end FROM services") {
			return exec(`INSERT INTO routes (service_id,caddy_node_id,domain,upstream_port,upstream_scheme,kind,status)
				VALUES (1,1,'draft.example',10002,'http','proxy','disabled')`)
		}
		return nil
	})
	form := baseEditForm()
	form.Set("port", "10002")
	if loc := postHostEdit(t, db, form); !strings.Contains(loc, "backend+port+already+in+use") {
		t.Fatalf("expected port collision, response %s", loc)
	}
}

func TestClonePortLimits(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	admin := &auth.Session{UserID: 1, Role: "super_admin"}
	packageExec(t, db, "UPDATE services SET allowed_port_start=10001, allowed_port_end=10001")
	check := func(want string) {
		t.Helper()
		loc := packagePost(h.HostsClone, admin, "7", nil).Header().Get("Location")
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM routes").Scan(&count); err != nil || count != 1 || !strings.Contains(loc, url.QueryEscape(want)) {
			t.Fatalf("expected %q and no draft: routes=%d err=%v response=%s", want, count, err, loc)
		}
	}
	check("backend port already in use")
	// The node's admin port cannot be assigned even when it is unused.
	packageExec(t, db, "UPDATE routes SET upstream_port=2018")
	packageExec(t, db, "UPDATE services SET allowed_port_start=2018, allowed_port_end=2019")
	check("backend port already in use")
	packageExec(t, db, "UPDATE services SET allowed_port_end=2020")
	packageExec(t, db, "UPDATE plans SET max_ports=1")
	check("plan limit reached: max ports")
	packageExec(t, db, "UPDATE routes SET upstream_external=1, upstream_port=443")
	rec := packagePost(h.HostsClone, admin, "7", nil)
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM routes WHERE upstream_external=1 AND upstream_port=443").Scan(&count); err != nil || count != 2 {
		t.Fatalf("external port changed: count=%d err=%v response=%s", count, err, rec.Header().Get("Location"))
	}
}

func TestPackageClonePlacement(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'ssl'),(9,'websocket')")
	packageExec(t, db, "UPDATE caddy_nodes SET max_routes=1 WHERE id=1")
	clone := func() int64 {
		t.Helper()
		rec := packagePost(h.HostsClone, sess, "7", nil)
		var id int64
		if err := db.QueryRow("SELECT id FROM routes WHERE status='disabled' AND domain='clone-of-locked.example'").Scan(&id); err != nil {
			t.Fatalf("clone: %v, response %s", err, rec.Header().Get("Location"))
		}
		return id
	}
	check := func(query string, want int, args ...any) {
		t.Helper()
		var got int
		if err := db.QueryRow(query, args...).Scan(&got); err != nil || got != want {
			t.Fatalf("%s: got %d want %d err=%v", query, got, want, err)
		}
	}
	// No eligible node: the draft must roll back with its reservation.
	packagePost(h.HostsClone, sess, "7", nil)
	check("SELECT COUNT(*) FROM routes", 1)
	check("SELECT current_routes FROM caddy_nodes WHERE id=1", 1)

	packageExec(t, db, `INSERT INTO caddy_nodes (id,name,api_url,public_hostname,node_group_id,max_routes,current_routes,is_enabled,approved_at)
		VALUES (2,'edge2','http://127.0.0.1:2','edge2.example',1,10,0,1,CURRENT_TIMESTAMP)`)
	id := clone()
	check("SELECT caddy_node_id FROM routes WHERE id=?", 2, id)
	check("SELECT current_routes FROM caddy_nodes WHERE id=2", 1)
	if err := h.Routes.Delete(context.Background(), 0, id); err != nil {
		t.Fatal(err)
	}
	check("SELECT current_routes FROM caddy_nodes WHERE id=1", 1)
	check("SELECT current_routes FROM caddy_nodes WHERE id=2", 0)

	packageExec(t, db, "UPDATE caddy_nodes SET max_routes=10 WHERE id=1")
	// A failed peer assignment must roll back both counters and the draft.
	packageExec(t, db, "UPDATE node_groups SET mode='active_active' WHERE id=1")
	packageExec(t, db, `CREATE TRIGGER reject_peer BEFORE INSERT ON route_node_assignments
		WHEN NEW.node_id=2 BEGIN SELECT RAISE(ABORT, 'peer unavailable'); END`)
	packagePost(h.HostsClone, sess, "7", nil)
	check("SELECT COUNT(*) FROM routes", 1)
	check("SELECT current_routes FROM caddy_nodes WHERE id=1", 1)
	check("SELECT current_routes FROM caddy_nodes WHERE id=2", 0)
	check("SELECT COUNT(*) FROM route_node_assignments", 0)
	packageExec(t, db, "DROP TRIGGER reject_peer")

	for _, mode := range []string{"active_active", "failover"} {
		packageExec(t, db, "UPDATE node_groups SET mode=? WHERE id=1", mode)
		id = clone()
		check("SELECT COUNT(*) FROM route_node_assignments WHERE route_id=? AND node_id IN (1,2)", 2, id)
		check("SELECT current_routes FROM caddy_nodes WHERE id=1", 2)
		check("SELECT current_routes FROM caddy_nodes WHERE id=2", 1)
		if err := h.Routes.Delete(context.Background(), 0, id); err != nil {
			t.Fatal(err)
		}
		check("SELECT current_routes FROM caddy_nodes WHERE id=1", 1)
		check("SELECT current_routes FROM caddy_nodes WHERE id=2", 0)
		check("SELECT COUNT(*) FROM route_node_assignments WHERE route_id=?", 0, id)
	}
}

func TestPackageStreamGrants(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	form := url.Values{
		"listen_port": {"15441"}, "upstream_port": {"9000"},
		"backend_ip": {"10.0.0.10"}, "node_id": {"1"}, "match_mode": {"any"},
	}
	post := func(handler http.HandlerFunc, id string, refuse bool) {
		t.Helper()
		rec := packagePost(handler, sess, id, form)
		loc := rec.Header().Get("Location")
		if loc == "" || strings.Contains(loc, "err=") != refuse {
			t.Fatalf("expected refusal=%v, got %d %s", refuse, rec.Code, loc)
		}
	}
	post(h.StreamsCreate, "", true)
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'l4')")
	packageExec(t, db, "UPDATE reseller_plans SET max_services_total=2 WHERE id=9")
	packageExec(t, db, `CREATE TRIGGER reject_stream BEFORE INSERT ON stream_routes
		BEGIN SELECT RAISE(ABORT, 'listener unavailable'); END`)
	post(h.StreamsCreate, "", true)
	var services int
	if err := db.QueryRow("SELECT COUNT(*) FROM services").Scan(&services); err != nil || services != 1 {
		t.Fatalf("failed stream left a subscription: services=%d err=%v", services, err)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM clients WHERE user_id=2") != 0 {
		t.Fatal("failed stream consumed a client slot")
	}
	packageExec(t, db, "DROP TRIGGER reject_stream")
	post(h.StreamsCreate, "", false)
	var id int64
	if err := db.QueryRow(`SELECT sr.id FROM stream_routes sr JOIN services s ON s.id=sr.service_id
		JOIN clients c ON c.id=s.client_id WHERE sr.listen_port=15441 AND c.user_id=2 AND c.reseller_id=7`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	packageExec(t, db, "DELETE FROM reseller_plan_features WHERE reseller_plan_id=9")
	form.Set("cidr_allow", "10.0.0.0/8")
	form.Set("cidr_deny", "10.1.0.0/16")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), false)
	// Splitting and recombining the same ranges needs no new l4 grant.
	form.Set("cidr_allow", "10.0.0.0/9,10.128.0.0/9")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), false)
	form.Set("cidr_allow", "10.0.0.0/8")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), false)
	form.Set("cidr_deny", "10.1.0.0/17,10.1.128.0/17")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), false)
	form.Del("cidr_deny")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), true)
	form.Set("cidr_deny", "10.1.0.0/16")
	// Consolidate the first two ranges while dropping the third.
	form.Set("cidr_allow", "10.0.0.0/10,10.64.0.0/10,10.128.0.0/10")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), false)
	form.Set("cidr_allow", "10.0.0.0/9")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), false)
	form.Set("cidr_allow", "10.0.0.0/8")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), true)
	form.Set("cidr_allow", "10.0.0.0/9")
	form.Set("listen_port", "15442")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), true)
	form.Set("listen_port", "15441")
	form.Set("cidr_deny", "10.1.0.0/16,10.64.0.0/10")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), false)
	form.Set("cidr_allow", "10.0.0.0/10")
	form.Set("cidr_deny", "10.1.0.0/16")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), false)
	form.Set("cidr_allow", "10.0.0.0/9")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), true)
	form.Set("cidr_deny", "10.1.0.0/16,10.64.0.0/10")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), false)
	form.Set("cidr_allow", "10.1.0.0/24")
	form.Del("cidr_deny")
	post(h.StreamsUpdate, strconv.FormatInt(id, 10), true)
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

func TestPackageRouteEdit(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	form := baseEditForm()
	form.Set("ssl", "1")
	form.Set("websocket", "1")
	form.Set("cache_enabled", "1")
	form.Set("backend_ip", "10.0.0.20")
	post := func(refuse bool) {
		t.Helper()
		loc := packagePost(h.HostsUpdate, sess, "7", form).Header().Get("Location")
		if loc == "" || strings.Contains(loc, "err=") != refuse {
			t.Fatalf("expected refusal=%v, got %s", refuse, loc)
		}
	}
	post(true)
	var changed int
	if err := db.QueryRow("SELECT COUNT(*) FROM routes WHERE cache_enabled=1 OR backend_ip_override IS NOT NULL").Scan(&changed); err != nil || changed != 0 {
		t.Fatalf("partial edit: changed=%d err=%v", changed, err)
	}
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'cache')")
	post(false)
	packageExec(t, db, "DELETE FROM reseller_plan_features WHERE reseller_plan_id=9")
	form.Set("tag", "keep")
	post(false)
	form.Set("cache_public", "1")
	post(true)
	form.Del("cache_enabled")
	post(false)

	// The editor normalizes legacy separators on save. Only a new host
	// should require fresh grants after a downgrade.
	const legacy = "One.example;two.example\tthree.example four.example"
	packageExec(t, db, "UPDATE routes SET aliases=? WHERE id=7", legacy)
	form.Set("aliases", legacy)
	post(false)
	form.Set("aliases", legacy+",new.example")
	post(true)
	form.Set("aliases", "two.example,one.example")
	post(false)

	// A refused location change must preserve the previous block.
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'path')")
	form.Set("loc_path[]", "/team/private")
	form.Set("loc_action[]", "block")
	post(false)
	packageExec(t, db, "DELETE FROM reseller_plan_features WHERE reseller_plan_id=9")
	form.Set("loc_path[]", "/team")
	post(true)
	var path string
	if err := db.QueryRow("SELECT path_glob FROM route_location_rules WHERE route_id=7 AND action='block'").Scan(&path); err != nil || path != "/team/private/*" {
		t.Fatalf("stored block=%q err=%v", path, err)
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

	create := func(ip, reference string) int64 {
		t.Helper()
		form.Set("backend_ip", ip)
		form.Set("external_reference", reference)
		rec := packagePost(h.ServicesCreate, sess, "", form)
		var created int64
		var stored string
		if err := h.DB().QueryRow("SELECT id, external_reference FROM services WHERE backend_ip=?", ip).Scan(&created, &stored); err != nil {
			t.Fatalf("admin create: %v response=%s", err, rec.Header().Get("Location"))
		}
		if stored != reference {
			t.Fatalf("admin create stored %q, want %q", stored, reference)
		}
		return created
	}

	// References that differ only in surrounding whitespace identify distinct services.
	const createdRef = " Order-42 "
	created := create("192.0.2.20", createdRef)
	if retry := provision(1, createdRef, http.StatusOK); retry != created {
		t.Fatalf("retry after admin create returned service %d, want %d", retry, created)
	}

	// The admin form preserves all spaces, but FOSSBilling rejects a blank retry key.
	create("192.0.2.21", "  ")
	provision(1, "  ", http.StatusBadRequest)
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

func TestServiceMoveResetsTelemetryAtomically(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "INSERT INTO clients (id,user_id,reseller_id) VALUES (2,2,7)")
	packageExec(t, db, "UPDATE routes SET route_binding='original', telemetry_since='2020-01-01' WHERE id=7")
	packageExec(t, db, "INSERT INTO host_access_log (route_id,ts) VALUES (7,CURRENT_TIMESTAMP)")
	packageExec(t, db, "INSERT INTO log_rollups (route_id,bucket_start) VALUES (7,CURRENT_TIMESTAMP)")
	packageExec(t, db, "INSERT INTO waf_events (route_id,ts) VALUES (7,CURRENT_TIMESTAMP)")
	packageExec(t, db, "CREATE TRIGGER stop_move BEFORE UPDATE ON waf_events BEGIN SELECT RAISE(ABORT,'stop'); END")
	move := func(client, retained int) {
		t.Helper()
		packagePost(h.ServicesUpdate, sess, "1", url.Values{
			"name": {"svc"}, "client_id": {"2"}, "plan_id": {"1"},
			"backend_ip": {"10.9.9.9"}, "port_start": {"10000"}, "port_end": {"20000"},
		})
		var owner, original, oldTime, logs, buckets, linked, total int
		err := db.QueryRow(`SELECT s.client_id, r.route_binding='original', r.telemetry_since='2020-01-01',
			(SELECT COUNT(*) FROM host_access_log WHERE route_id=7),
			(SELECT COUNT(*) FROM log_rollups WHERE route_id=7),
			(SELECT COUNT(*) FROM waf_events WHERE route_id=7), (SELECT COUNT(*) FROM waf_events)
			FROM services s JOIN routes r ON r.service_id=s.id WHERE r.id=7
			AND (r.route_binding='original' OR length(r.route_binding)=32)`).
			Scan(&owner, &original, &oldTime, &logs, &buckets, &linked, &total)
		if err != nil || owner != client || original != retained || oldTime != retained ||
			logs != retained || buckets != retained || linked != retained || total != 1 {
			t.Fatalf("owner=%d original=%d oldTime=%d logs=%d buckets=%d waf=%d/%d err=%v",
				owner, original, oldTime, logs, buckets, linked, total, err)
		}
	}
	move(1, 1)
	packageExec(t, db, "DROP TRIGGER stop_move")
	move(2, 0)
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

func checkAdminPlanCollisions(t *testing.T, db *sql.DB, base, pool string) {
	t.Helper()
	// The first fallback belongs to the platform but counts against reseller allocations.
	packageExec(t, db, `INSERT INTO plans (name,reseller_id,node_group_id,kind) VALUES
		(?,7,1,'npm'),(?,7,1,'npm'),('_admin-self-0-1-1',NULL,1,'restricted')`, base, pool)
	id, err := ensureAdminPlan(t.Context(), db, 1)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := ensureAdminPlan(t.Context(), db, 1); err != nil || again != id {
		t.Fatalf("plan after collision=%d, retry=%d err=%v", id, again, err)
	}
	var platform bool
	if err := db.QueryRow("SELECT reseller_id IS NULL AND node_group_id=1 AND kind='npm' FROM plans WHERE id=?", id).Scan(&platform); err != nil || !platform {
		t.Fatalf("platform plan=%v err=%v", platform, err)
	}
}

func TestAdminPlanExistingCollisions(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	checkAdminPlanCollisions(t, db, "_admin-self", "_admin-self-1")
	packageExec(t, db, "UPDATE resellers SET overselling_allowed=0 WHERE id=7")
	packageExec(t, db, "UPDATE reseller_plans SET max_domains_total=2 WHERE id=9")
	packageExec(t, db, "UPDATE plans SET max_domains=1 WHERE id=1")
	form := url.Values{
		"domain": {"fallback.example"}, "node_group_id": {"1"},
		"kind": {"redirect"}, "redirect_url": {"https://target.example/"},
	}
	rec := packagePost(h.HostsCreate, sess, "", form)
	if countRows(t, db, `SELECT COUNT(*) FROM routes r JOIN services s ON s.id=r.service_id
		JOIN plans p ON p.id=s.plan_id JOIN clients c ON c.id=s.client_id
		WHERE r.domain='fallback.example' AND p.name='_admin-self-0-1-2' AND p.kind='npm'
		AND p.reseller_id IS NULL AND c.reseller_id=7 AND c.user_id=2`) != 1 {
		t.Fatalf("fallback provisioning failed: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	form.Set("domain", "over-quota.example")
	if rec := packagePost(h.HostsCreate, sess, "", form); !strings.Contains(rec.Body.String(), "domain limit reached") {
		t.Fatalf("expected the real domain cap to apply, got %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestPackageExternalHostProvisioning(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	h.Quota = &quota.Service{DB: h.DB}
	packageExec(t, db, "UPDATE reseller_plans SET max_services_total=2 WHERE id=9")
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'ssl'),(9,'external')")
	planID, err := ensureAdminPlan(context.Background(), db, 1)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "192.0.2.19"
	form := url.Values{
		"domain": {"external.example"}, "node_group_id": {"1"},
		"upstream_external": {"1"}, "external_host": {origin},
	}
	refuse := func(reason string) {
		t.Helper()
		rec := packagePost(h.HostsCreate, sess, "", form)
		if !strings.Contains(rec.Body.String(), reason) {
			t.Fatalf("expected %q, got status %d location %s", reason, rec.Code, rec.Header().Get("Location"))
		}
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM services").Scan(&count); err != nil || count != 1 {
			t.Fatalf("services after refusal=%d err=%v", count, err)
		}
		if countRows(t, db, "SELECT COUNT(*) FROM clients WHERE user_id=2") != 0 {
			t.Fatalf("host refused for %q consumed a client slot", reason)
		}
	}
	refuse("not in allowlist")
	h.Routes.ExternalUpstreamAllowlist = []string{origin}
	refuse("encryption not configured")
	h.Routes.EncryptSecret = func(string) (string, error) { return "encrypted", nil }
	packageExec(t, db, "UPDATE plans SET external_proxy_enabled=0 WHERE id=?", planID)
	refuse("plan does not permit external")

	// The last service slot is still available once the plan allows the host.
	packageExec(t, db, "UPDATE plans SET external_proxy_enabled=1 WHERE id=?", planID)
	h.Routes.EncryptSecret = func(string) (string, error) { return "", errors.New("encryption failed") }
	refuse("encryption failed")
	h.Routes.EncryptSecret = func(string) (string, error) { return "encrypted", nil }
	packageExec(t, db, "UPDATE reseller_plans SET max_domains_total=1 WHERE id=9")
	refuse("domain limit reached")
	packageExec(t, db, "UPDATE reseller_plans SET max_domains_total=2 WHERE id=9")
	packageExec(t, db, "UPDATE caddy_nodes SET max_routes=1 WHERE id=1")
	refuse("no Caddy node available")
	packageExec(t, db, "UPDATE caddy_nodes SET max_routes=10 WHERE id=1")
	form.Set("domain", "bad domain")
	refuse("invalid domain")
	form.Set("domain", "external.example")
	rec := packagePost(h.HostsCreate, sess, "", form)
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM routes r JOIN services s ON r.service_id=s.id
		WHERE r.domain='external.example' AND r.upstream_external=1 AND s.plan_id=?
		AND r.domain_verified=0 AND LENGTH(r.verify_token)=32`, planID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("external routes=%d err=%v response=%d %s", count, err, rec.Code, rec.Header().Get("Location"))
	}
}

func TestAdminImportServiceRollback(t *testing.T) {
	h, admin := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE reseller_plans SET max_clients=2 WHERE id=9")
	req := httptest.NewRequest(http.MethodPost, "/admin/", nil)
	req = req.WithContext(middleware.ContextWithSession(req.Context(), admin))
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'websocket')")
	backup := npmBackup{
		ProxyHosts: []npmProxyHost{{
			Enabled: 1, DomainNames: []string{"locked.example"}, ForwardHost: "10.0.0.12", ForwardPort: 8080,
		}},
		RedirectionHosts: []npmRedirectHost{{
			Enabled: 1, DomainNames: []string{"locked.example"}, ForwardDomainName: "target.example",
		}},
	}
	result := h.runNpmImport(req, backup, false)
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM services").Scan(&count); err != nil || count != 1 || result.Skipped != 2 {
		t.Fatalf("services=%d err=%v import=%+v", count, err, result)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM clients WHERE user_id=2") != 0 {
		t.Fatal("rejected import consumed the last client slot")
	}

	// A rejected proxy precedes the first successful redirect. Later domains
	// must reuse that client even though the package is now full.
	backup.RedirectionHosts[0].DomainNames = []string{"first.example", "second.example", "locked.example"}
	result = h.runNpmImport(req, backup, false)
	if result.Skipped != 2 || result.Imported != 2 {
		t.Fatalf("mixed import: %+v", result)
	}
	if countRows(t, db, `SELECT COUNT(*) FROM routes r JOIN services s ON s.id=r.service_id
		JOIN clients c ON c.id=s.client_id WHERE c.user_id=2 AND c.reseller_id=7
		AND s.backend_ip='0.0.0.0' AND r.domain_verified=0 AND LENGTH(r.verify_token)=32`) != 2 {
		t.Fatal("imported redirects must belong to the reseller's self-client and require DNS proof")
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
	packageExec(t, db, "DROP TEMPORARY TABLE plans")
	packageExec(t, db, "CREATE TEMPORARY TABLE plan_fixture LIKE plans")
	packageExec(t, db, "CREATE TEMPORARY TABLE plans LIKE plan_fixture")
	checkAdminPlanCollisions(t, db, "_ÁDMIN-self", "_admin-sélf-1")
}

func TestPackageClientCreateWithCustomFields(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE reseller_plans SET max_clients=2 WHERE id=9")
	packageExec(t, db, `INSERT INTO custom_field_defs (entity_type,field_key,label,field_type,required)
		VALUES ('client','region','Region','text',1)`)
	form := url.Values{
		"display_name": {"New client"}, "email": {"new@example.org"},
		"password": {"test-password-123"}, "cf_region": {"west"},
	}
	rec := packagePost(h.ClientsCreate, sess, "", form)
	var fields string
	if err := db.QueryRow(`SELECT c.custom_fields FROM clients c JOIN users u ON u.id=c.user_id
		WHERE u.email='new@example.org' AND c.reseller_id=7`).Scan(&fields); err != nil || fields != `{"region":"west"}` {
		t.Fatalf("custom fields=%q err=%v redirect=%s", fields, err, rec.Header().Get("Location"))
	}
}

func TestPackageSelfClientQuota(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE reseller_plans SET max_clients=1 WHERE id=9")
	if _, err := ensureAdminClient(t.Context(), db, sess.UserID, sess.ResellerID); !errors.Is(err, quota.ErrClientQuota) {
		t.Fatalf("self-provision at limit: %v", err)
	}
	packageExec(t, db, "UPDATE reseller_plans SET max_clients=2 WHERE id=9")
	id, err := ensureAdminClient(t.Context(), db, sess.UserID, sess.ResellerID)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := ensureAdminClient(t.Context(), db, sess.UserID, sess.ResellerID); err != nil || again != id {
		t.Fatalf("reuse at limit: id=%d err=%v", again, err)
	}
}

func TestPackageTransferCapacity(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE plans SET max_domains=3, kind='restricted' WHERE id=1")
	packageExec(t, db, "INSERT INTO clients (id,user_id) VALUES (2,2)")
	packageExec(t, db, `INSERT INTO services (id,client_id,name,backend_ip,allowed_port_start,allowed_port_end,plan_id,node_group_id)
		VALUES (2,2,'other','10.9.9.8',10000,20000,1,1)`)
	packageExec(t, db, `INSERT INTO routes (service_id,caddy_node_id,domain,upstream_port,upstream_scheme,kind,status)
		VALUES (2,1,'other.example',10002,'http','proxy','disabled')`)
	rid := int64(7)
	for _, tc := range []struct {
		clients, services, domains int
		oversell                   bool
		want                       error
	}{
		{1, 0, 0, false, quota.ErrClientQuota},
		{2, 1, 0, false, quota.ErrServiceQuota},
		{2, 2, 5, false, quota.ErrDomainQuota},
		{2, 2, 1, true, quota.ErrDomainQuota},
		{2, 2, 2, true, nil},
	} {
		packageExec(t, db, "UPDATE reseller_plans SET max_clients=?, max_services_total=?, max_domains_total=? WHERE id=9",
			tc.clients, tc.services, tc.domains)
		packageExec(t, db, "UPDATE resellers SET overselling_allowed=? WHERE id=7", tc.oversell)
		if err := h.Resellers.AssignClient(t.Context(), 2, &rid); !errors.Is(err, tc.want) {
			t.Fatalf("transfer %+v: %v", tc, err)
		}
		var owned bool
		if err := db.QueryRow("SELECT COALESCE(reseller_id,0)=7 FROM clients WHERE id=2").Scan(&owned); err != nil || owned != (tc.want == nil) {
			t.Fatalf("transfer %+v: owned=%v err=%v", tc, owned, err)
		}
	}
}

func TestPackageNPMTransfer(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE reseller_plans SET max_domains_total=3 WHERE id=9")
	packageExec(t, db, "UPDATE plans SET kind='npm', reseller_id=7, max_domains=2 WHERE id=1")
	packageExec(t, db, "INSERT INTO clients (id,user_id) VALUES (2,2)")
	packageExec(t, db, "INSERT INTO plans (id,name,node_group_id,kind,max_domains) VALUES (2,'retail',1,'npm',2)")
	packageExec(t, db, `INSERT INTO services (id,client_id,name,backend_ip,allowed_port_start,allowed_port_end,plan_id,node_group_id)
		VALUES (2,2,'other','10.9.9.8',10000,20000,2,1)`)
	rid := int64(7)
	if err := h.Resellers.AssignClient(t.Context(), 2, &rid); !errors.Is(err, quota.ErrDomainQuota) {
		t.Fatalf("transfer with two ordinary npm plans: %v", err)
	}
	packageExec(t, db, "UPDATE plans SET name='_admin-self', max_domains=1000000 WHERE id=2")
	if err := h.Resellers.AssignClient(t.Context(), 2, &rid); err != nil {
		t.Fatalf("transfer with internal hosts plan: %v", err)
	}
}

func TestPackagePlatformPlanUpdate(t *testing.T) {
	for _, writer := range []string{"panel", "api"} {
		t.Run(writer, func(t *testing.T) {
			h, _ := packageHandlers(t)
			db := h.DB()
			packageExec(t, db, "UPDATE reseller_plans SET max_domains_total=5 WHERE id=9")
			packageExec(t, db, "UPDATE plans SET kind='restricted', max_domains=2 WHERE id=1")
			packageExec(t, db, "INSERT INTO resellers (id,name,slug,status,reseller_plan_id) VALUES (8,'other','other','active',9)")
			packageExec(t, db, "INSERT INTO clients (id,user_id,reseller_id) VALUES (2,2,8)")
			packageExec(t, db, `INSERT INTO services (id,client_id,name,backend_ip,allowed_port_start,allowed_port_end,plan_id,node_group_id)
				VALUES (2,2,'second','10.9.9.8',10000,20000,1,1),(3,2,'third','10.9.9.7',10000,20000,1,1)`)
			save := func(domains, want int) {
				t.Helper()
				value := strconv.Itoa(domains)
				if writer == "panel" {
					form := url.Values{
						"name": {"basic"}, "max_ports": {"5"}, "max_domains": {value}, "node_group_id": {"1"},
					}
					sess := &auth.Session{UserID: 1, Role: "super_admin"}
					loc := packagePost(h.PlansUpdate, sess, "1", form).Header().Get("Location")
					if loc == "" || strings.Contains(loc, "err=") != (domains != want) {
						t.Fatalf("max_domains=%d: %s", domains, loc)
					}
				} else {
					req := httptest.NewRequest(http.MethodPatch, "/api/v1/plans/1", strings.NewReader(`{"max_domains":`+value+`}`))
					rc := chi.NewRouteContext()
					rc.URLParams.Add("id", "1")
					ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rc)
					caller := &middleware.APICaller{UserID: 1, Role: "super_admin"}
					rec := httptest.NewRecorder()
					newResellerAPIHandlers(db).PlanUpdate(rec, req.WithContext(middleware.ContextWithAPICaller(ctx, caller)))
					status := http.StatusOK
					if domains != want {
						status = http.StatusForbidden
					}
					if rec.Code != status {
						t.Fatalf("max_domains=%d: got %d %s", domains, rec.Code, rec.Body.String())
					}
				}
				var got int
				if err := db.QueryRow("SELECT max_domains FROM plans WHERE id=1").Scan(&got); err != nil || got != want {
					t.Fatalf("stored max_domains=%d, want %d: %v", got, want, err)
				}
			}
			save(3, 2) // Only reseller 8 would exceed its package (2 x 3).
			packageExec(t, db, "UPDATE resellers SET overselling_allowed=1 WHERE id=8")
			save(3, 3)
			save(6, 3) // Reseller 7 is still limited.
			packageExec(t, db, "UPDATE reseller_plans SET max_domains_total=1 WHERE id=9")
			save(2, 2) // A reduction stays possible after a downgrade.
		})
	}
}

func TestPackagePlanDowngrade(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, `UPDATE plans SET reseller_id=7, kind='restricted', max_domains=4,
		ssl_enabled=1, allow_egress_ip=1, rate_limit_rpm=100 WHERE id=1`)
	packageExec(t, db, "UPDATE reseller_plans SET max_domains_total=2, rate_limit_rpm_cap=50 WHERE id=9")
	packageExec(t, db, "DELETE FROM reseller_plan_node_groups WHERE reseller_plan_id=9")
	form := url.Values{
		"name": {"renamed"}, "max_ports": {"5"}, "max_domains": {"4"}, "node_group_id": {"1"},
		"ssl": {"1"}, "allow_egress_ip": {"1"}, "rate_limit_rpm": {"100"},
	}
	save := func(refuse bool) {
		t.Helper()
		loc := packagePost(h.PlansUpdate, sess, "1", form).Header().Get("Location")
		if loc == "" || strings.Contains(loc, "err=") != refuse {
			t.Fatalf("refuse=%v form=%v response=%s", refuse, form, loc)
		}
	}
	save(false)
	form.Set("max_domains", "3")
	form.Set("rate_limit_rpm", "80")
	form.Del("allow_egress_ip")
	save(false)
	form.Set("allow_egress_ip", "1")
	save(true)
	form.Del("allow_egress_ip")
	form.Set("rate_limit_rpm", "81")
	save(true)
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'rate_limit')")
	save(true) // The grant does not lift the RPM cap.
	form.Set("rate_limit_rpm", "50")
	form.Set("max_domains", "4")
	save(true)
	form.Set("kind", "npm")
	save(true) // Changing kind cannot hide a reseller's capacity increase.
	form.Del("kind")
	form.Set("max_domains", "3")
	form.Set("node_group_id", "2")
	save(true)
	form.Set("node_group_id", "1")
	packageExec(t, db, "UPDATE resellers SET can_create_plans=0 WHERE id=7")
	save(true)
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM plans WHERE id=1 AND name='renamed' AND max_domains=3
		AND allow_egress_ip=0 AND rate_limit_rpm=80 AND node_group_id=1`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("unexpected saved plan: n=%d err=%v", n, err)
	}
}

func TestPackageServiceReallocation(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE plans SET max_domains=2, kind='restricted' WHERE id=1")
	packageExec(t, db, "INSERT INTO plans (id,name,node_group_id,kind,max_domains) VALUES (2,'large',1,'restricted',4)")
	packageExec(t, db, "UPDATE reseller_plans SET max_services_total=1, max_domains_total=3 WHERE id=9")
	form := url.Values{
		"client_id": {"1"}, "name": {"edited"}, "plan_id": {"2"}, "backend_ip": {"10.9.9.9"},
		"port_start": {"10000"}, "port_end": {"20000"},
	}
	save := func(handler http.HandlerFunc, want int) {
		t.Helper()
		loc := packagePost(handler, sess, "1", form).Header().Get("Location")
		var plan int
		if err := db.QueryRow("SELECT plan_id FROM services WHERE id=1").Scan(&plan); err != nil || plan != want {
			t.Fatalf("plan=%d want %d err=%v response=%s", plan, want, err, loc)
		}
	}
	save(h.ServicesUpdate, 1)
	save(h.ClientChangePlan, 1)
	packageExec(t, db, "UPDATE resellers SET overselling_allowed=1 WHERE id=7")
	save(h.ServicesUpdate, 2)
	packageExec(t, db, "UPDATE resellers SET overselling_allowed=0 WHERE id=7")
	packageExec(t, db, "UPDATE reseller_plans SET max_domains_total=1 WHERE id=9")
	form.Set("plan_id", "1")
	save(h.ClientChangePlan, 1) // Reduces allocation even though still over cap.

	// Replacing unlimited capacity also reduces usage, even when the new
	// finite allocation alone exceeds the downgraded package.
	packageExec(t, db, "UPDATE plans SET max_domains=0 WHERE id=1")
	form.Set("plan_id", "2")
	save(h.ServicesUpdate, 2)
	form.Set("plan_id", "1")
	save(h.ServicesUpdate, 2) // The reverse would add unlimited capacity.
	save(h.ClientChangePlan, 2)
	// Bulk replacement removes the unlimited subscription while keeping
	// the existing finite one. Both end up on plan 2.
	packageExec(t, db, `INSERT INTO services (id,client_id,name,backend_ip,allowed_port_start,allowed_port_end,plan_id,node_group_id)
		VALUES (2,1,'extra','10.9.9.8',10000,20000,1,1)`)
	form.Set("plan_id", "2")
	loc := packagePost(h.ClientChangePlan, sess, "1", form).Header().Get("Location")
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM services WHERE client_id=1 AND plan_id=2").Scan(&count); err != nil || count != 2 {
		t.Fatalf("bulk reduction: count=%d err=%v response=%s", count, err, loc)
	}
}

func TestPackagePlacementWriters(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	api := newResellerAPIHandlers(db)
	api.Routes = h.Routes
	caller := &middleware.APICaller{UserID: 3, Role: "admin"}
	bill := fbProvisioner(t, h, caller)
	first := bill(1, "original", http.StatusCreated)
	packageExec(t, db, "DELETE FROM reseller_plan_node_groups WHERE reseller_plan_id=9")
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'ssl'),(9,'websocket')")
	if retry := bill(1, "original", http.StatusOK); retry != first {
		t.Fatal("retry should not consume a new placement")
	}
	bill(1, "new", http.StatusForbidden)
	write := func(handler http.HandlerFunc, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		rec := httptest.NewRecorder()
		handler(rec, req.WithContext(middleware.ContextWithAPICaller(req.Context(), caller)))
		if rec.Code != want {
			t.Fatalf("want %d got %d: %s", want, rec.Code, rec.Body.String())
		}
	}
	const service = `{"client_id":1,"name":"new","backend_ip":"192.0.2.27","plan_id":1,"allowed_port_start":10000,"allowed_port_end":20000}`
	const route = `{"service_id":1,"domain":"new.example","upstream_port":10002}`
	write(api.ServiceCreate, service, http.StatusForbidden)
	write(api.RouteCreate, route, http.StatusForbidden)
	if loc := packagePost(h.HostsClone, sess, "7", nil).Header().Get("Location"); !strings.Contains(loc, "node+group") {
		t.Fatalf("clone outside package: %s", loc)
	}
	packageExec(t, db, "INSERT INTO reseller_plan_node_groups VALUES (9,1)")
	packageExec(t, db, "UPDATE reseller_plans SET max_services_total=2, max_domains_total=1 WHERE id=9")
	write(api.ServiceCreate, service, http.StatusForbidden)
	write(api.RouteCreate, route, http.StatusForbidden)
	packageExec(t, db, "UPDATE reseller_plans SET max_services_total=3, max_domains_total=0 WHERE id=9")
	write(api.ServiceCreate, service, http.StatusCreated)
	write(api.RouteCreate, route, http.StatusCreated)
}

func TestPackageNpmPlacementAndPreview(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "INSERT INTO node_groups (id,name) VALUES (2,'second')")
	packageExec(t, db, `INSERT INTO caddy_nodes (id,name,api_url,public_hostname,node_group_id,max_routes,current_routes,is_enabled,approved_at)
		VALUES (2,'edge2','http://127.0.0.1:2','edge2.example',2,10,0,1,CURRENT_TIMESTAMP)`)
	packageExec(t, db, "UPDATE reseller_plan_node_groups SET node_group_id=2 WHERE reseller_plan_id=9")
	backup := npmBackup{RedirectionHosts: []npmRedirectHost{{
		DomainNames: []string{"from.example"}, ForwardDomainName: "to.example", Enabled: 1, SSLForced: true,
	}}}
	run := func(actor *auth.Session, dry bool) npmImportResult {
		req := httptest.NewRequest(http.MethodPost, "/admin/tools/npm-import", nil)
		return h.runNpmImport(req.WithContext(middleware.ContextWithSession(req.Context(), actor)), backup, dry)
	}
	if result := run(sess, true); result.Skipped != 1 || result.Imported != 0 {
		t.Fatalf("preview without SSL: %+v", result)
	}
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'ssl')")
	if result := run(&auth.Session{UserID: 3, Role: "admin", Restricted: true}, false); len(result.Errors) == 0 {
		t.Fatalf("client-scoped self-provision: %+v", result)
	}
	if result := run(sess, false); result.Imported != 1 {
		t.Fatalf("import: %+v", result)
	}
	var node int
	if err := db.QueryRow("SELECT caddy_node_id FROM routes WHERE domain='from.example'").Scan(&node); err != nil || node != 2 {
		t.Fatalf("import placement=%d err=%v", node, err)
	}
}

func TestPackageClientRouteEdits(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	client := &ClientHandlers{DB: h.DB, Logger: h.Logger, Routes: h.Routes}
	sess := &auth.Session{UserID: 1, Role: "client"}
	form := url.Values{"domain": {"locked.example"}, "upstream_port": {"10001"}, "force_https": {"1"}}
	save := func(refuse bool) {
		t.Helper()
		loc := packagePost(client.RouteEditSave, sess, "7", form).Header().Get("Location")
		if loc == "" || strings.Contains(loc, "err=") != refuse {
			t.Fatalf("refuse=%v form=%v response=%s", refuse, form, loc)
		}
	}
	save(false)
	form.Set("websocket", "1")
	save(true)
	form.Del("websocket")
	form.Set("domain", "other.example")
	save(true)
	var domain string
	if err := db.QueryRow("SELECT domain FROM routes WHERE id=7 AND domain_verified=1 AND force_https=1").Scan(&domain); err != nil || domain != "locked.example" {
		t.Fatalf("refused change lost proof: domain=%q err=%v", domain, err)
	}
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'ssl')")
	save(false)
}

func TestPackageClientRouteCreate(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	client := &ClientHandlers{DB: h.DB, Logger: h.Logger, Routes: h.Routes}
	sess := &auth.Session{UserID: 1, Role: "client"}
	form := url.Values{
		"service_id": {"1"}, "domain": {"client.example"}, "upstream_port": {"10002"},
		"ssl": {"1"}, "websocket": {"1"},
	}
	create := func(wantErr string) {
		t.Helper()
		rec := packagePost(client.RouteCreate, sess, "", form)
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil || rec.Code != http.StatusSeeOther {
			t.Fatalf("want %q, got %d %v (%v)", wantErr, rec.Code, loc, err)
		}
		if got := loc.Query().Get("err"); (got == "") != (wantErr == "") || !strings.Contains(got, wantErr) {
			t.Fatalf("want %q, got %q", wantErr, got)
		}
		if wantErr != "" && countRows(t, db, "SELECT COUNT(*) FROM routes") != 1 {
			t.Fatal("refusal created a route")
		}
	}
	create("feature not granted by package: ssl")
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'ssl')")
	create("feature not granted by package: websocket")
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'websocket')")
	packageExec(t, db, "UPDATE reseller_plans SET max_domains_total=1 WHERE id=9")
	create("reseller domain limit")
	packageExec(t, db, "UPDATE reseller_plans SET max_domains_total=2 WHERE id=9")
	create("")
	if countRows(t, db, `SELECT COUNT(*) FROM routes WHERE domain='client.example'
		AND ssl_enabled=1 AND websocket=1 AND domain_verified=0`) != 1 {
		t.Fatal("granted client host missing or already verified")
	}
}

func TestPackageScopedPanelEditAfterServiceMove(t *testing.T) {
	for _, kind := range []string{"host", "stream"} {
		t.Run(kind, func(t *testing.T) {
			h, _ := packageHandlers(t)
			db := h.DB()
			packageExec(t, db, "INSERT INTO clients (id,user_id) VALUES (2,2)")
			sess := &auth.Session{UserID: 3, Role: "admin", Restricted: true}
			// Move before the first owner read after authorization. A move at
			// the second read would trigger the stale-service check instead.
			handler, query := h.HostsUpdate, "SELECT s.id, s.client_id, s.backend_ip"
			form := baseEditForm()
			form.Set("cache_enabled", "1")
			if kind == "stream" {
				packageExec(t, db, `INSERT INTO stream_routes (id,service_id,caddy_node_id,protocol,listen_port,upstream_port)
					VALUES (7,1,1,'tcp',15000,9000)`)
				handler, query = h.StreamsUpdate, "SELECT sr.caddy_node_id, sv.client_id, sr.protocol"
				form = url.Values{"listen_port": {"15001"}, "match_mode": {"any"}}
			}
			// The initial scope check saw client 1. The write must not inherit
			// the platform-direct client's exemption from package grants.
			moved := false
			setMTLSSQLHook(t, func(exec func(string) error, q string) error {
				if !moved && strings.Contains(q, query) {
					moved = true
					return exec("UPDATE services SET client_id=2 WHERE id=1")
				}
				return nil
			})
			if rec := packagePost(handler, sess, "7", form); !moved || rec.Code != http.StatusForbidden {
				t.Fatalf("moved=%v status=%d location=%s", moved, rec.Code, rec.Header().Get("Location"))
			}
			if countRows(t, db, "SELECT COUNT(*) FROM services WHERE id=1 AND client_id=2") != 1 {
				t.Fatal("service did not move to client 2")
			}
			if countRows(t, db, "SELECT COUNT(*) FROM routes WHERE cache_enabled=1") != 0 ||
				countRows(t, db, "SELECT COUNT(*) FROM stream_routes WHERE listen_port=15001") != 0 {
				t.Fatal("out-of-scope edit was persisted")
			}
		})
	}
}

func TestPackageCloneEgress(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE routes SET outbound_ip_mode='random' WHERE id=7")
	packageExec(t, db, "UPDATE plans SET allow_egress_ip=0 WHERE id=1")
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'ssl'),(9,'websocket'),(9,'egress')")
	clone := func(want int) {
		t.Helper()
		loc := packagePost(h.HostsClone, sess, "7", nil).Header().Get("Location")
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM routes WHERE outbound_ip_mode='random'").Scan(&n); err != nil || n != want {
			t.Fatalf("egress routes=%d want %d err=%v response=%s", n, want, err, loc)
		}
	}
	clone(1)
	packageExec(t, db, "UPDATE plans SET allow_egress_ip=1 WHERE id=1")
	packageExec(t, db, "DELETE FROM reseller_plan_features WHERE reseller_plan_id=9 AND feature='egress'")
	clone(1)
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'egress')")
	clone(2)
}

func TestPackageHostEgressPlanChange(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE plans SET allow_egress_ip=1 WHERE id=1")
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'egress')")
	// The package still allows egress when the service loses its entitlement.
	changed := false
	setMTLSSQLHook(t, func(exec func(string) error, query string) error {
		if !changed && strings.Contains(query, "s.backend_ip, r.backend_ip_override") {
			changed = true
			return exec("UPDATE plans SET allow_egress_ip=0 WHERE id=1")
		}
		return nil
	})
	form := baseEditForm()
	form.Set("outbound_ip_mode", "random")
	form.Set("tag", "refused")
	loc := packagePost(h.HostsUpdate, sess, "7", form).Header().Get("Location")
	if !changed || !strings.Contains(loc, "plan+does+not+allow+custom+egress") {
		t.Fatalf("plan change=%v response=%s", changed, loc)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM routes WHERE id=7 AND (outbound_ip_mode='random' OR tag='refused')") != 0 {
		t.Fatal("refused egress edit changed the host")
	}
}

func TestPackageWeightedPoolAfterDowngrade(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	h.Routes.WeightedLBAvailable = true
	form := baseEditForm()
	form.Set("ssl", "1")
	form.Set("lb_policy", "weighted_round_robin")
	form["upstream_host[]"] = []string{"10.9.9.10", "10.9.9.11"}
	form["upstream_port[]"] = []string{"10002", "10003"}
	form["upstream_weight[]"] = []string{"2", "3"}
	save := func(refuse bool) {
		t.Helper()
		loc := packagePost(h.HostsUpdate, sess, "7", form).Header().Get("Location")
		if loc == "" || strings.Contains(loc, "err=") != refuse || (refuse && !strings.Contains(loc, "weighted_lb")) {
			t.Fatalf("refuse=%v response=%s", refuse, loc)
		}
	}
	save(true)
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'weighted_lb')")
	save(false)
	packageExec(t, db, "UPDATE resellers SET reseller_plan_id=NULL WHERE id=7")
	form.Set("tag", "retained")
	save(false)
	form["upstream_enabled[]"] = []string{"1", "0"}
	save(false)
	form["upstream_enabled[]"] = []string{"1", "1"}
	form.Set("tag", "refused")
	save(true)
	if countRows(t, db, `SELECT COUNT(*) FROM route_upstreams u JOIN routes r ON r.id=u.route_id
		WHERE r.id=7 AND r.tag='retained' AND r.status='active' AND r.lb_policy='weighted_round_robin'
		AND u.port=10003 AND u.enabled=0`) != 1 {
		t.Fatal("refusal changed the saved pool or its host")
	}
}

func TestPackageWildcardEdit(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE plans SET wildcard_enabled=1 WHERE id=1")
	packageExec(t, db, "INSERT INTO dns_providers (name,provider,api_token_enc) VALUES ('locked.example','cloudflare','x')")
	form := baseEditForm()
	form.Set("ssl", "1")
	form.Set("wildcard_enabled", "1")
	form.Set("wildcard_zone", "locked.example")
	save := func(refuse bool) {
		t.Helper()
		loc := packagePost(h.HostsUpdate, sess, "7", form).Header().Get("Location")
		if loc == "" || strings.Contains(loc, "err=") != refuse {
			t.Fatalf("refuse=%v response=%s", refuse, loc)
		}
	}
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'wildcard')")
	save(true)
	packageExec(t, db, "UPDATE reseller_plan_features SET feature='dns01' WHERE reseller_plan_id=9")
	save(true)
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'wildcard')")
	save(false)

	// Losing the grants and provider must not block an unrelated edit,
	// including when an older row stores the zone in mixed case.
	packageExec(t, db, "DELETE FROM reseller_plan_features WHERE reseller_plan_id=9")
	packageExec(t, db, "DELETE FROM dns_providers WHERE name='locked.example'")
	packageExec(t, db, "UPDATE routes SET wildcard_zone='Locked.Example' WHERE id=7")
	form.Set("tag", "retained")
	save(false)
	if countRows(t, db, "SELECT COUNT(*) FROM routes WHERE id=7 AND wildcard_enabled=1 AND tag='retained'") != 1 {
		t.Fatal("existing wildcard was lost on save")
	}
	form.Del("wildcard_enabled")
	save(false)
}

func TestPackageLegacyHostDefaults(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	h.Routes.GeoModuleAvailable = true
	packageExec(t, db, "UPDATE plans SET allow_egress_ip=1 WHERE id=1")
	packageExec(t, db, `UPDATE routes SET geo_mode='deny', geo_countries='us, PL', cache_enabled=1, cache_ttl_secs=0,
		outbound_ip_mode='random', outbound_ip='192.0.2.1' WHERE id=7`)
	form := baseEditForm()
	form.Set("ssl", "1")
	form.Set("geo_mode", "deny")
	form.Set("geo_countries", "PL,US")
	form.Set("outbound_ip_mode", "random")
	form.Set("cache_enabled", "1")
	form.Set("cache_ttl_secs", "60")
	form.Set("tag", "keep")
	if loc := packagePost(h.HostsUpdate, sess, "7", form).Header().Get("Location"); loc == "" || strings.Contains(loc, "err=") {
		t.Fatalf("normalized settings refused: %s", loc)
	}
	form.Set("cache_ttl_secs", "61")
	if loc := packagePost(h.HostsUpdate, sess, "7", form).Header().Get("Location"); !strings.Contains(loc, "err=") {
		t.Fatalf("larger cache TTL accepted: %s", loc)
	}
	var tag string
	if err := db.QueryRow(`SELECT tag FROM routes WHERE id=7 AND cache_ttl_secs=60 AND geo_countries='PL,US'
		AND outbound_ip_mode='random' AND COALESCE(outbound_ip,'')=''`).Scan(&tag); err != nil || tag != "keep" {
		t.Fatalf("tag=%q err=%v", tag, err)
	}
}

func TestPackageStreamMatcherChanges(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, `INSERT INTO stream_routes (id,service_id,caddy_node_id,protocol,listen_port,upstream_port)
		VALUES (5,1,1,'tcp',15000,9000)`)
	for _, tc := range []struct {
		mode, old, next string
		wider           bool
	}{
		{"http_host", "*.example", "db.example", false},
		{"http_host", "*.example", "db.example.", true},
		{"http_host", "*.example.", "db.example.", false},
		{"sni", "*.example", "a.b.example", true},
		{"sni", "db.example", "*.example", true},
		{"sni", "DB.EXAMPLE,web.example", "db.example", false},
		{"rdp", "Team", "Team", false},
		{"rdp", "team", "TEAM/User", false},
		{"rdp", "Team", "team/user", false},
		{"rdp", "team/user", "team", true},
		{"rdp", "team", "", true},
	} {
		packageExec(t, db, "UPDATE stream_routes SET match_mode=?, match_values=? WHERE id=5", tc.mode, tc.old)
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		u := streamUpdate{
			Scope:       reseller.FeatureScope{Limited: true, ClientID: 1, ResellerID: sess.ResellerID},
			MatchMode:   tc.mode,
			MatchValues: tc.next,
			ListenPort:  15000,
		}
		err = u.checkGrant(t.Context(), tx, 5)
		rollbackTx(tx)
		if (err != nil) != tc.wider || (err != nil && !strings.Contains(err.Error(), "package bounds")) {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestPackageAPIPolicyGrants(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	api := newResellerAPIHandlers(db)
	api.Routes = h.Routes
	api.Routes.WAFModuleAvailable = true
	api.Routes.RateLimitModuleAvailable = true
	caller := &middleware.APICaller{UserID: 2, Role: "admin"}
	write := func(handler http.HandlerFunc, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", "7")
		ctx := middleware.ContextWithAPICaller(withChi(req.Context(), rc), caller)
		rec := httptest.NewRecorder()
		handler(rec, req.WithContext(ctx))
		if rec.Code != want {
			t.Fatalf("%s: want %d got %d: %s", body, want, rec.Code, rec.Body.String())
		}
	}
	const create = `{"service_id":1,"domain":"policy.example","upstream_port":10002,"ssl":false,
		"waf_enabled":true,"rate_limit_enabled":true}`
	write(api.RouteCreate, create, http.StatusForbidden)
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'waf')")
	write(api.RouteCreate, create, http.StatusForbidden)
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'rate_limit')")
	write(api.RouteCreate, create, http.StatusCreated)
	write(api.RouteUpdate, `{"waf_enabled":true,"rate_limit_enabled":true,"rate_limit_max_events":80}`, http.StatusOK)
	packageExec(t, db, "DELETE FROM reseller_plan_features WHERE reseller_plan_id=9")
	write(api.RouteUpdate, `{"rate_limit_max_events":70,"rate_limit_window":"60s"}`, http.StatusOK)
	write(api.RouteUpdate, `{"waf_blocking":true}`, http.StatusForbidden)
	write(api.RouteUpdate, `{"rate_limit_window":"30s"}`, http.StatusForbidden)
	write(api.RouteUpdate, `{"rate_limit_max_events":71}`, http.StatusForbidden)
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM routes WHERE id=7 AND waf_enabled=1 AND waf_blocking=0
		AND rate_max_events=70 AND rate_window='60s'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("policy rollback: n=%d err=%v", n, err)
	}
}

func TestRoutePortScreensEffectiveBackend(t *testing.T) {
	t.Setenv("REDIS_ADDR", "10.9.9.9:10002")
	h, _ := packageHandlers(t)
	db := h.DB()
	client := &ClientHandlers{DB: h.DB, Logger: h.Logger, Routes: h.Routes}
	form := url.Values{"domain": {"locked.example"}, "upstream_port": {"10002"}}
	for _, query := range []string{
		"UPDATE routes SET backend_ip_override=NULL",
		"UPDATE routes SET backend_ip_override='::ffff:10.9.9.9'",
	} {
		packageExec(t, db, query)
		if rec := patchRoute7(t, db, `{"upstream_port":10002}`); rec.Code != http.StatusBadRequest {
			t.Fatalf("API edit: status=%d body=%s", rec.Code, rec.Body.String())
		}
		rec := packagePost(client.RouteEditSave, &auth.Session{UserID: 1, Role: "client"}, "7", form)
		if !strings.Contains(rec.Header().Get("Location"), "upstream+target+is+not+allowed") {
			t.Fatalf("client edit: %s", rec.Header().Get("Location"))
		}
		if countRows(t, db, "SELECT COUNT(*) FROM routes WHERE id=7 AND upstream_port=10001") != 1 {
			t.Fatal("refused edit changed the port")
		}
	}
	packageExec(t, db, "UPDATE services SET allowed_port_start=10001, allowed_port_end=10002")
	packagePost(h.HostsClone, &auth.Session{UserID: 1, Role: "super_admin"}, "7", nil)
	if countRows(t, db, "SELECT COUNT(*) FROM routes") != 1 {
		t.Fatal("clone reserved a blocked endpoint")
	}
	packageExec(t, db, "UPDATE routes SET backend_ip_override='10.9.9.8'")
	if rec := patchRoute7(t, db, `{"upstream_port":10002}`); rec.Code != http.StatusOK {
		t.Fatalf("independent override: %d %s", rec.Code, rec.Body.String())
	}
}

func TestPackageClientEditConcurrentClone(t *testing.T) {
	h, _ := packageHandlers(t)
	client := &ClientHandlers{DB: h.DB, Logger: h.Logger, Routes: h.Routes}
	setMTLSSQLHook(t, func(exec func(string) error, query string) error {
		if strings.Contains(query, "SELECT allowed_port_start, allowed_port_end FROM services") {
			return exec(`INSERT INTO routes (service_id,caddy_node_id,domain,upstream_port,upstream_scheme,kind,status)
				VALUES (1,1,'draft.example',10002,'http','proxy','disabled')`)
		}
		return nil
	})
	form := url.Values{"domain": {"locked.example"}, "upstream_port": {"10002"}}
	rec := packagePost(client.RouteEditSave, &auth.Session{UserID: 1, Role: "client"}, "7", form)
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, url.QueryEscape(mapRouteErr(routes.ErrPortInUse))) {
		t.Fatalf("client edit ignored concurrent reservation: %s", loc)
	}
}

func TestPackageScopedEditConcurrentMove(t *testing.T) {
	h, _ := packageHandlers(t)
	api := newResellerAPIHandlers(h.DB())
	api.Routes = h.Routes
	packageExec(t, h.DB(), "INSERT INTO clients (id,user_id) VALUES (2,2)")
	packageExec(t, h.DB(), "UPDATE routes SET websocket=0 WHERE id=7")
	setMTLSSQLHook(t, func(exec func(string) error, query string) error {
		if strings.Contains(query, "SELECT allowed_port_start, allowed_port_end FROM services") {
			return exec("UPDATE services SET client_id=2 WHERE id=1")
		}
		return nil
	})
	caller := &middleware.APICaller{UserID: 3, Role: "admin"}
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", "7")
	req := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"websocket":true}`))
	rec := httptest.NewRecorder()
	api.RouteUpdate(rec, req.WithContext(middleware.ContextWithAPICaller(withChi(req.Context(), rc), caller)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("edit after owner changed: %d %s", rec.Code, rec.Body.String())
	}
	var enabled bool
	if err := h.DB().QueryRow("SELECT websocket FROM routes WHERE id=7").Scan(&enabled); err != nil || enabled {
		t.Fatalf("unexpected edit: websocket=%v err=%v", enabled, err)
	}
}
