package handlers

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

// editFormHandlers builds an AdminHandlers wired for full HTTP round-trips
// (unlike postHostEdit's callers, these tests need real template rendering).
func editFormHandlers(t *testing.T, db *sql.DB) *AdminHandlers {
	t.Helper()
	tpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatalf("load admin templates: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bg, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cancel() // cancelled background context: no real Caddy push in tests
	return &AdminHandlers{
		DB:        func() *sql.DB { return db },
		Logger:    logger,
		Templates: tpls,
		Routes:    &routes.Service{DB: db, Logger: logger, BgCtx: bg},
	}
}

func postHostEditRec(h *AdminHandlers, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/admin/hosts/7/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "7")
	ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
	ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: 1, Role: "super_admin"})
	rec := httptest.NewRecorder()
	h.HostsUpdate(rec, req.WithContext(ctx))
	return rec
}

func getHostEditRec(h *AdminHandlers) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/admin/hosts/7/edit", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "7")
	ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
	ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: 1, Role: "super_admin"})
	rec := httptest.NewRecorder()
	h.HostsEdit(rec, req.WithContext(ctx))
	return rec
}

func TestHostsEditTunnelBindingsRoundTrip(t *testing.T) {
	db := hostTunnelPlacementDB(t)
	h := editFormHandlers(t, db)
	if _, err := db.Exec(`INSERT INTO customer_wg_peer (id, client_id, node_id, name, assigned_ip, status) VALUES
		(5, 2, 1, 'sso', '100.96.0.8', 'active'), (6, 2, 1, 'dns', '100.96.0.9', 'active')`); err != nil {
		t.Fatal(err)
	}
	form := baseEditForm()
	form.Set("backend_ip", "100.96.0.7")
	form.Set("via_wg_peer_id", "4")
	form.Set("sso_provider_url", "https://idp.internal")
	form.Set("sso_via_wg_peer_id", "5")
	form.Set("dns_resolver_via_wg_peer_id", "6")

	// A super-admin submitting the form cannot confer operator privileges
	// on an ordinary service owner, even on a validation retry.
	form.Set("domain", "")
	if rec := postHostEditRec(h, form); rec.Code != http.StatusUnprocessableEntity || strings.Contains(rec.Body.String(), "WG tunnel #4 ") {
		t.Fatalf("unexpected peer options for a client-owned route, status %d", rec.Code)
	}
	if _, err := db.Exec("UPDATE users SET role='super_admin' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	selected := regexp.MustCompile(`<option value="([0-9]+)"[^>]* selected>`)
	readPeers := func(body string) {
		t.Helper()
		for _, field := range []string{"via_wg_peer_id", "sso_via_wg_peer_id", "dns_resolver_via_wg_peer_id"} {
			_, rest, _ := strings.Cut(body, `name="`+field+`"`)
			options, _, _ := strings.Cut(rest, "</select>")
			match := selected.FindStringSubmatch(options)
			if match == nil || match[1] != form.Get(field) || strings.Contains(options, "WG tunnel #3 ") {
				t.Fatalf("unexpected %s options: %s", field, options)
			}
			form.Set(field, match[1])
		}
	}
	retry := postHostEditRec(h, form)
	if retry.Code != http.StatusUnprocessableEntity {
		t.Fatalf("validation retry status = %d", retry.Code)
	}
	readPeers(retry.Body.String())
	form.Set("domain", "locked.example")
	save := func() {
		t.Helper()
		rec := postHostEditRec(h, form)
		if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || strings.Contains(loc, "err=") {
			t.Fatalf("save failed: %d %s", rec.Code, loc)
		}
	}
	save()
	rec := getHostEditRec(h)
	body := rec.Body.String()
	backend := regexp.MustCompile(`name="backend_ip" value="([^"]*)"`).FindStringSubmatch(body)
	if rec.Code != http.StatusOK || backend == nil || backend[1] != "" {
		t.Fatalf("expected a blank backend for the selected peer, status %d", rec.Code)
	}
	readPeers(body)
	form.Set("backend_ip", backend[1])
	save()

	// After failover the stored IDs still identify their groups. Each
	// revoked base is available only in the field that already uses it.
	for _, q := range []string{
		`UPDATE caddy_nodes SET public_hostname='edge2.example', tunnel_enabled=1 WHERE id=2`,
		`UPDATE routes SET caddy_node_id=2 WHERE id=7`,
		`UPDATE customer_wg_peer SET status='revoked', peer_group_id=CASE id WHEN 4 THEN 'ha' WHEN 5 THEN 'sso' ELSE 'dns' END
		 WHERE id IN (4,5,6)`,
		`INSERT INTO customer_wg_peer (id,client_id,node_id,peer_group_id,name,assigned_ip,status) VALUES
		 (7,2,2,'sso','sso2','100.96.0.10','active'), (8,2,2,'dns','dns2','100.96.0.11','active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	body = getHostEditRec(h).Body.String()
	readPeers(body)
	if strings.Count(body, "WG tunnel #4 ") != 1 {
		t.Fatal("revoked backend offered for another binding")
	}
	form.Set("domain", "")
	readPeers(postHostEditRec(h, form).Body.String())
	form.Set("domain", "locked.example")
	form.Set("tag", "retained")
	save()
	for field, other := range map[string]string{"via_wg_peer_id": "5", "sso_via_wg_peer_id": "4", "dns_resolver_via_wg_peer_id": "4"} {
		previous := form.Get(field)
		form.Set(field, other)
		if loc := postHostEditRec(h, form).Header().Get("Location"); !strings.Contains(loc, url.QueryEscape(routes.ErrTunnelNotOnNode.Error())) {
			t.Fatalf("new revoked binding for %s: %s", field, loc)
		}
		form.Set(field, previous)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM routes WHERE id=7 AND backend_ip_override IS NULL
		AND via_wg_peer_id=4 AND sso_via_wg_peer_id=5 AND dns_resolver_via_wg_peer_id=6 AND tag='retained'`); n != 1 {
		t.Fatal("resubmitting the editor changed the peer bindings or restored the service backend")
	}
	setMTLSSQLHook(t, func(exec func(string) error, q string) error {
		if strings.Contains(q, "s.backend_ip, r.backend_ip_override") {
			return exec("UPDATE routes SET sso_via_wg_peer_id=NULL WHERE id=7")
		}
		return nil
	})
	if loc := postHostEditRec(h, form).Header().Get("Location"); !strings.Contains(loc, "route+changed") {
		t.Fatalf("concurrently removed binding was treated as existing: %s", loc)
	}
}

func TestHostsEditRejectsIncompleteTunnelOptions(t *testing.T) {
	db := hostTunnelPlacementDB(t)
	h := editFormHandlers(t, db)
	// SQLite raises integer overflow when the option's name is read.
	if _, err := db.Exec(`CREATE TEMP VIEW customer_wg_peer AS
		SELECT id, client_id, node_id, peer_group_id, abs(-9223372036854775808) AS name,
		       assigned_ip, status FROM main.customer_wg_peer`); err != nil {
		t.Fatal(err)
	}
	if rec := getHostEditRec(h); rec.Code != http.StatusInternalServerError {
		t.Fatalf("rendered a form with missing tunnel options, status %d", rec.Code)
	}
}

// HPG-022: a route absent from CompileResults (never compiled since upgrade)
// must render as "unchecked", never fall back to the "published" (ok) pill.
func TestHostsList_CompileBadgeUnknownNeverShowsOK(t *testing.T) {
	db := mtlsTLSEditDB(t) // route 7, last_compile_status left NULL by the fixture
	h := editFormHandlers(t, db)

	req := httptest.NewRequest(http.MethodGet, "/admin/hosts", nil)
	ctx := middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 1, Role: "super_admin"})
	rec := httptest.NewRecorder()
	h.HostsList(rec, req.WithContext(ctx))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "unchecked") {
		t.Error("route missing from CompileResults must show the unchecked pill")
	}
	if strings.Contains(body, ">published<") {
		t.Error("a never-compiled route must never render the ok/published pill")
	}

	// Now record a real compile outcome and confirm it DOES surface.
	if _, err := db.Exec(`UPDATE routes SET last_compile_status='quarantined', last_compile_reason='no grants', last_compile_at=CURRENT_TIMESTAMP WHERE id=7`); err != nil {
		t.Fatal(err)
	}
	rec2 := httptest.NewRecorder()
	h.HostsList(rec2, req.WithContext(ctx))
	if body2 := rec2.Body.String(); !strings.Contains(body2, "quarantined") {
		t.Error("a recorded compile outcome must surface as its own badge")
	}
}

func TestHostsUpdateRejectsPathBraces(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)
	for _, field := range []string{"path_prefix", "sso_paths", "portal_public_paths", "loc_path[]"} {
		form := baseEditForm()
		form.Set(field, "/{file./x}")
		form.Set("loc_action[]", "block")
		rec := postHostEditRec(h, form)
		if field == "loc_path[]" {
			if !strings.Contains(rec.Header().Get("Location"), "err=") {
				t.Error("expected a location path error")
			}
		} else if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: got status %d, want 422", field, rec.Code)
		}
	}
}

// portal_public_paths must save on POST and come back on the next GET -
// operators upgrading from the old implicit bypass need this to round-trip.
func TestHostsUpdate_PortalPublicPathsRoundTrips(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)

	form := baseEditForm()
	form.Set("portal_public_paths", "/assets/*, *.js")
	rec := postHostEditRec(h, form)
	if loc := rec.Header().Get("Location"); strings.Contains(loc, "err=") {
		t.Fatalf("save rejected: %s (body %s)", loc, rec.Body.String())
	}

	var stored string
	if err := db.QueryRow("SELECT COALESCE(portal_public_paths,'') FROM routes WHERE id = 7").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	// sanitizePathList prefixes bare globs with "/", same as the sibling sso_paths field.
	if stored != "/assets/*,/*.js" {
		t.Errorf("portal_public_paths stored = %q, want /assets/*,/*.js", stored)
	}

	getRec := getHostEditRec(h)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET edit status = %d", getRec.Code)
	}
	if body := getRec.Body.String(); !strings.Contains(body, "/assets/*") || !strings.Contains(body, "*.js") {
		t.Error("edit form did not reload the saved portal_public_paths value")
	}
}

// HPG-023: a validation failure must return 422 (never a 303 that would
// replay the POST on refresh) and echo back what the operator just typed,
// not the value still sitting in the DB.
func TestHostsUpdate_ValidationErrorKeepsSubmittedValues(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)

	form := baseEditForm()
	form.Set("domain", "") // triggers the "domain required" field error
	form.Set("path_prefix", "/keep-me-xyz")
	rec := postHostEditRec(h, form)

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422; body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "/keep-me-xyz") {
		t.Error("re-rendered form lost a field the operator typed alongside the bad one")
	}
	if strings.Contains(body, "locked.example") {
		t.Error("re-rendered form fell back to the stored domain instead of the (empty) submitted one")
	}
	if !strings.Contains(body, "domain required") {
		t.Error("field-scoped error message missing from the re-rendered form")
	}

	// Nothing must have been written.
	var storedPrefix string
	if err := db.QueryRow("SELECT COALESCE(path_prefix,'') FROM routes WHERE id = 7").Scan(&storedPrefix); err != nil {
		t.Fatal(err)
	}
	if storedPrefix == "/keep-me-xyz" {
		t.Error("a rejected submission must not be persisted")
	}
}

func TestHostsUpdate_CookieSecretSurvivesValidationRetry(t *testing.T) {
	for _, tc := range []struct {
		field, invalid, valid string
		keepBasicAuth         bool
	}{
		{"path_prefix", "/HPG-Portal/oauth/complete", "", false},
		{"health_uri", "/%zz", "/healthz", false},
		{"sso_hosts", "xn--z.example.com", "locked.example", true},
	} {
		t.Run(tc.field, func(t *testing.T) {
			db := mtlsTLSEditDB(t)
			h := editFormHandlers(t, db)
			if _, err := db.Exec(`UPDATE routes SET lb_policy = 'cookie', lb_cookie_secret = 'sealed-original' WHERE id = 7`); err != nil {
				t.Fatal(err)
			}
			form := baseEditForm()
			form.Set("lb_policy", "cookie")
			form.Set("lb_cookie_secret", "unsaved-replacement")
			form.Set(tc.field, tc.invalid)
			if tc.keepBasicAuth {
				// Exercise the other UPDATE branch.
				form.Set("basic_auth_user", "alice")
				form.Set("basic_auth_keep", "1")
			}
			rec := postHostEditRec(h, form)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("invalid edit status = %d, want 422", rec.Code)
			}
			body := rec.Body.String()
			if strings.Contains(body, "sealed-original") || strings.Contains(body, "unsaved-replacement") {
				t.Fatal("validation response exposed a cookie secret")
			}
			if !strings.Contains(body, `name="lb_cookie_secret"`) || !strings.Contains(body, `name="lb_cookie_secret_clear"`) {
				t.Fatal("retry form lost the saved cookie secret controls")
			}
			if strings.Contains(body, `name="lb_cookie_secret_clear" value="1" checked`) {
				t.Fatal("retry selected clear without an explicit request")
			}

			// Correct only the invalid field. The browser submits the redacted input empty.
			form.Set(tc.field, tc.valid)
			form.Set("lb_cookie_secret", "")
			rec = postHostEditRec(h, form)
			if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "flash=") {
				t.Fatalf("retry failed: status %d, location %q", rec.Code, rec.Header().Get("Location"))
			}
			var stored string
			if err := db.QueryRow("SELECT lb_cookie_secret FROM routes WHERE id = 7").Scan(&stored); err != nil {
				t.Fatal(err)
			}
			if stored != "sealed-original" {
				t.Fatal("retry changed the saved cookie secret")
			}
		})
	}
}

func TestHostsUpdate_CookieSecretReplaceAndClear(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)
	h.Routes.EncryptSecret = func(s string) (string, error) { return "sealed-" + s, nil }
	if _, err := db.Exec(`UPDATE routes SET lb_policy = 'cookie', lb_cookie_secret = 'legacy-value' WHERE id = 7`); err != nil {
		t.Fatal(err)
	}
	form := baseEditForm()
	form.Set("lb_policy", "cookie")
	form.Set("lb_cookie_secret", "new-secret")
	postHostEditRec(h, form)
	checkStored := func(want string) {
		t.Helper()
		var stored string
		if err := db.QueryRow("SELECT lb_cookie_secret FROM routes WHERE id = 7").Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if stored != want {
			t.Fatal("unexpected stored cookie secret")
		}
	}
	checkStored("sealed-new-secret")
	body := getHostEditRec(h).Body.String()
	if strings.Contains(body, "new-secret") || !strings.Contains(body, `name="lb_cookie_secret_clear"`) {
		t.Fatal("edit form should offer to clear the saved secret without revealing it")
	}

	form.Set("lb_cookie_secret", "")
	form.Set("lb_cookie_secret_clear", "1")
	form.Set("health_uri", "/%zz")
	rec := postHostEditRec(h, form)
	if !strings.Contains(rec.Body.String(), `name="lb_cookie_secret_clear" value="1" checked`) {
		t.Fatal("retry lost the explicit clear request")
	}
	checkStored("sealed-new-secret")
	form.Set("health_uri", "/healthz")
	postHostEditRec(h, form)
	checkStored("")
}

// A stored basic-auth username must not steer the removal form's action
// (e.g. "../../x#" re-targets it), and removal is keyed by row id on the route.
func TestHostsEdit_BasicAuthRemovalKeyedByID(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)
	for _, s := range []string{
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme, kind, status)
		   VALUES (8, 1, 1, 'other.example', 10002, 'http', 'proxy', 'active')`,
		`INSERT INTO route_basic_auth_users (id, route_id, username, bcrypt_hash)
		   VALUES (41, 7, '../../users/5/reset#', 'x'), (42, 8, 'other', 'x')`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("seed %q: %v", s, err)
		}
	}

	body := getHostEditRec(h).Body.String()
	if !strings.Contains(body, `action="/admin/hosts/7/basic-auth/41/delete"`) || strings.Contains(body, "/users/5/reset#/delete") {
		t.Fatal("removal form action must be built from the account id, not the username")
	}

	remove := func(uid string) {
		req := httptest.NewRequest(http.MethodPost, "/admin/hosts/7/basic-auth/"+uid+"/delete", nil)
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", "7")
		rctx.URLParams.Add("uid", uid)
		ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
		ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: 1, Role: "super_admin"})
		h.BasicAuthRemoveUser(httptest.NewRecorder(), req.WithContext(ctx))
	}
	remove("42") // belongs to route 8
	remove("41")
	var own, other int
	if err := db.QueryRow(`SELECT COUNT(CASE WHEN id = 41 THEN 1 END), COUNT(CASE WHEN id = 42 THEN 1 END)
		FROM route_basic_auth_users`).Scan(&own, &other); err != nil {
		t.Fatal(err)
	}
	if own != 0 || other != 1 {
		t.Fatalf("accounts left (route 7, route 8) = (%d, %d), want (0, 1)", own, other)
	}
}

func TestHostEditRejectsInvalidSettings(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)
	for _, tc := range []struct {
		field, value string
		flash        bool
	}{
		{"basic_auth_user", "{x}", true},
		{"basic_auth_user", strings.Repeat("a", 65), true},
		{"access_deny", "10.0.0.0/08", false},
		{"sso_hosts", "xn--z.example.com", false},
		{"health_uri", "/%zz", false},
		{"lb_policy", "header", false},
		{"lb_policy", "query", false},
		{"rate_window", "0s", true},
		{"rate_window", "-1m", true},
	} {
		form := baseEditForm()
		form.Set("port", "10002")
		form.Set("basic_auth_keep", "1")
		if tc.field == "rate_window" && tc.value == "0s" {
			form.Set("rate_enabled", "1")
		}
		form.Set(tc.field, tc.value)
		rec := postHostEditRec(h, form)
		if tc.flash {
			if !strings.Contains(rec.Header().Get("Location"), "err=") {
				t.Errorf("%s=%q missing error redirect", tc.field, tc.value)
			}
		} else if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s=%q returned %d", tc.field, tc.value, rec.Code)
		}
		var port int
		if err := db.QueryRow("SELECT upstream_port FROM routes WHERE id = 7").Scan(&port); err != nil {
			t.Fatal(err)
		}
		if port != 10001 {
			t.Fatalf("%s=%q changed the route", tc.field, tc.value)
		}
	}
}

func TestBasicAuthAddUserRejectsPlaceholder(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)
	form := url.Values{"username": {"{x}"}, "password": {"test-password"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/hosts/7/basic-auth", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "7")
	ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
	ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: 1, Role: "super_admin"})
	rec := httptest.NewRecorder()
	h.BasicAuthAddUser(rec, req.WithContext(ctx))

	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM route_basic_auth_users WHERE route_id = 7").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 || !strings.Contains(rec.Header().Get("Location"), "err=") {
		t.Fatalf("unexpected account count %d or redirect %q", count, rec.Header().Get("Location"))
	}
}

func TestClientEditRejectsInvalidHostMatcher(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := &ClientHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default()}
	form := url.Values{"domain": {"xn--z.example.com"}, "upstream_port": {"10001"}}
	req := httptest.NewRequest(http.MethodPost, "/app/routes/7/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "7")
	ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
	ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: 1, Role: "client"})
	rec := httptest.NewRecorder()
	h.RouteEditSave(rec, req.WithContext(ctx))

	var domain string
	if err := db.QueryRow("SELECT domain FROM routes WHERE id = 7").Scan(&domain); err != nil {
		t.Fatal(err)
	}
	if domain != "locked.example" || !strings.Contains(rec.Header().Get("Location"), "err=invalid+domain") {
		t.Fatalf("domain %q, redirect %q", domain, rec.Header().Get("Location"))
	}
}

func TestHostAndStreamRanges(t *testing.T) {
	for _, raw := range []string{"10.0.0.0/08", "2001:db8::/032", "fe80::1%en0", "bogus"} {
		if _, err := sanitizeCIDRList(raw); err == nil {
			t.Errorf("host accepted %q", raw)
		}
		if _, err := parseCIDRList(raw); err == nil {
			t.Errorf("stream accepted %q", raw)
		}
	}
	got, err := sanitizeCIDRList("10.0.0.0/8,192.0.2.1 2001:DB8::/32\n2001:db8::/32")
	if err != nil || got != "10.0.0.0/8,192.0.2.1/32,2001:db8::/32" {
		t.Fatalf("normalized list %q, error %v", got, err)
	}
}

func TestSSOHostNames(t *testing.T) {
	got, err := sanitizeHostList("Bücher.example, xn--bcher-kva.example; alias.example")
	if err != nil || got != "xn--bcher-kva.example,alias.example" {
		t.Fatalf("normalized names %q, error %v", got, err)
	}
}
