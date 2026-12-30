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
	packageExec(t, db, "DROP TRIGGER reject_stream")
	post(h.StreamsCreate, "", false)
	var id int64
	if err := db.QueryRow("SELECT id FROM stream_routes WHERE listen_port=15441").Scan(&id); err != nil {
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
		WHERE r.domain='external.example' AND r.upstream_external=1 AND s.plan_id=?`, planID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("external routes=%d err=%v response=%d %s", count, err, rec.Code, rec.Header().Get("Location"))
	}
}

func TestAdminImportServiceRollback(t *testing.T) {
	h, admin := packageHandlers(t)
	db := h.DB()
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
