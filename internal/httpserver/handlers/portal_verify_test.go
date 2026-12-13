package handlers

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/portal"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

// portalVerifyDB seeds one host serving a public catch-all plus a protected
// /team-a route - the shape HPG-002 mis-resolved.
func portalVerifyDB(t *testing.T) *sql.DB {
	t.Helper()
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "verify.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, s := range []string{
		`INSERT INTO node_groups (id, name) VALUES (1, 'g1')`,
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES (1, 'edge1', 'http://n1:2019', 1, 1)`,
		`INSERT INTO plans (id, name, node_group_id) VALUES (1, 'p1', 1)`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		   VALUES (1, 1, 'svc', '10.0.0.9', 1, 65535, 1, 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, path_prefix, upstream_port, upstream_scheme,
		   ssl_enabled, status, kind, domain_verified, portal_protect)
		   VALUES (10, 1, 1, 'app.example', '', 8080, 'http', 1, 'active', 'proxy', 1, 0)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, path_prefix, upstream_port, upstream_scheme,
		   ssl_enabled, status, kind, domain_verified, portal_protect)
		   VALUES (11, 1, 1, 'app.example', '/team-a', 8080, 'http', 1, 'active', 'proxy', 1, 1)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("seed %q: %v", s, err)
		}
	}
	return db
}

func verifyRequest(uri string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://app.example/hpg-portal/verify", nil)
	r.Header.Set("X-Forwarded-Host", "app.example")
	if uri != "" {
		r.Header.Set("X-Forwarded-Uri", uri)
	}
	return r
}

func bindPortalGate(r *http.Request, key []byte, nodeID, routeID int64, prefix string) {
	scope := security.PortalGateScope{Domain: "app.example", PathPrefix: prefix}
	r.Header.Set(security.PortalGateHeaderRoute, strconv.FormatInt(routeID, 10))
	r.Header.Set(security.PortalGateHeaderNode, strconv.FormatInt(nodeID, 10))
	r.Header.Set(security.PortalGateHeaderToken, scope.Token(key, nodeID, routeID))
}

func TestVerifyBindsDecisionToExactRoute(t *testing.T) {
	db := portalVerifyDB(t)
	for _, q := range []string{
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES (2, 'edge2', 'http://n2:2019', 1, 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, path_prefix, upstream_port, upstream_scheme,
		   ssl_enabled, status, kind, domain_verified, portal_protect)
		   VALUES (12, 1, 2, 'app.example', '/team-a/docs', 8080, 'http', 1, 'active', 'proxy', 1, 0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	dbf := func() *sql.DB { return db }
	h := &PortalHandlers{DB: dbf, Portal: portal.New(dbf), GateKey: []byte("portal-verifier-test-key"), Logger: slog.Default()}
	req := func() *http.Request {
		r := verifyRequest("/team-a/docs/page?x=1")
		bindPortalGate(r, h.GateKey, 1, 11, "/team-a")
		return r
	}
	rec := httptest.NewRecorder()
	h.Verify(rec, req())
	if rec.Code != http.StatusFound {
		t.Fatalf("anonymous request to protected route with a public overlap on another node: status = %d, want 302", rec.Code)
	}

	t.Run("session grants apply to the serving route", func(t *testing.T) {
		h.RDB = portalTestRedis(t)
		for _, q := range []string{
			`INSERT INTO users (id, email, password_hash, role, is_active) VALUES (100, 'member@example.com', 'unused', 'client', 1)`,
			`INSERT INTO access_groups (id, name, client_id) VALUES (100, 'team-a', 1)`,
			`INSERT INTO access_group_members (group_id, user_id) VALUES (100, 100)`,
			`INSERT INTO route_access_grants (route_id, group_id) VALUES (11, 100)`,
			`INSERT INTO route_node_assignments (route_id, node_id) VALUES (11, 2)`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		rec := httptest.NewRecorder()
		if err := h.createPortalSession(context.Background(), rec, 100, "member@example.com", "Member", false); err != nil {
			t.Fatal(err)
		}
		cookie := cookieNamed(rec, portalCookie)
		if cookie == nil {
			t.Fatal("portal session cookie missing")
		}
		t.Cleanup(func() { h.RDB.Del(context.Background(), portalSessPrefix+cookie.Value) })
		check := func(r *http.Request, want int) {
			t.Helper()
			r = r.Clone(r.Context())
			r.AddCookie(cookie)
			rec := httptest.NewRecorder()
			h.Verify(rec, r)
			if rec.Code != want {
				t.Fatalf("status = %d, want %d", rec.Code, want)
			}
			if want == http.StatusOK && rec.Header().Get("X-Forwarded-User") != "Member" {
				t.Fatal("authorized verifier response is missing the user identity")
			}
		}
		check(req(), http.StatusOK)
		peer := req()
		bindPortalGate(peer, h.GateKey, 2, 11, "/team-a")
		check(peer, http.StatusOK)
		for _, tc := range []struct {
			header, value string
		}{
			{security.PortalGateHeaderToken, ""},
			{security.PortalGateHeaderToken, "invalid"},
			{security.PortalGateHeaderRoute, "12"},
			{security.PortalGateHeaderNode, "2"},
			{"X-Forwarded-Host", "other.example"},
		} {
			r := req()
			r.Header.Set(tc.header, tc.value)
			check(r, http.StatusFound)
		}
		change := func(q string) {
			t.Helper()
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		change(`DELETE FROM route_node_assignments WHERE route_id = 11 AND node_id = 2`)
		check(peer, http.StatusFound)
		change(`UPDATE routes SET path_prefix = '/other' WHERE id = 11`)
		check(req(), http.StatusFound)
		change(`UPDATE routes SET path_prefix = '/team-a' WHERE id = 11`)
		change(`DELETE FROM route_access_grants WHERE route_id = 11`)
		check(req(), http.StatusFound)
	})
}

// The resource identity comes from the gate config the panel emits. Without
// it - a direct hit on the verify endpoint, or a node running a config that
// never set the header - there is nothing to authorize against: deny.
func TestVerifyDeniesWithoutTrustedURI(t *testing.T) {
	db := portalVerifyDB(t)
	h := &PortalHandlers{DB: func() *sql.DB { return db }, Portal: portal.New(func() *sql.DB { return db })}

	for _, uri := range []string{"", "not-a-path", "https://evil.example/team-a", "//evil.example/x", "/\\evil.example"} {
		rec := httptest.NewRecorder()
		r := verifyRequest(uri)
		r.Header.Set("X-Forwarded-Host", "evil.example")
		h.Verify(rec, r)
		if rec.Code != http.StatusFound {
			t.Errorf("X-Forwarded-Uri %q: status = %d, want 302 (deny)", uri, rec.Code)
		}
		// Open-redirect guard: host-relative login URL, back pinned to "/".
		if loc := rec.Header().Get("Location"); loc != portalLoginPath+"?back=%2F" {
			t.Errorf("X-Forwarded-Uri %q: Location = %q, want same-origin login with back=/", uri, loc)
		}
	}
}

func TestPortalRequestPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"/team-a/docs?x=1", "/team-a/docs", true},
		{"/", "/", true},
		{"", "", false},
		{"team-a", "", false},
		{"https://evil.example/team-a", "", false},
		{"//evil.example/team-a", "", false},
	}
	for _, c := range cases {
		r := verifyRequest("")
		if c.in != "" {
			r.Header.Set("X-Forwarded-Uri", c.in)
		}
		got, ok := portalRequestPath(r)
		if got != c.want || ok != c.ok {
			t.Errorf("portalRequestPath(%q) = (%q, %v), want (%q, %v)", c.in, got, ok, c.want, c.ok)
		}
	}
}
