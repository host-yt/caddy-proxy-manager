package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

func panelChain() http.Handler {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	admin := RequireRole("super_admin", "admin", "support", "reseller")(
		ReadOnlyRoleAllowList("support", SupportReadPaths, SupportWritePaths)(
			ResellerAdminBoundary(ConfinedAdminPaths)(ok)))
	app := RequireRole("client")(ok)
	return RedirectRoleHome(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app" {
			app.ServeHTTP(w, r)
			return
		}
		admin.ServeHTTP(w, r)
	}))
}

func panelRequest(role, method, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req = req.WithContext(ContextWithSession(req.Context(), &auth.Session{UserID: 1, Role: role}))
	rec := httptest.NewRecorder()
	panelChain().ServeHTTP(rec, req)
	return rec
}

// The page a role is sent to after sign-in must open for that role.
func TestRoleHomeOpens(t *testing.T) {
	for _, role := range []string{"super_admin", "admin", "support", "reseller", "client"} {
		if rec := panelRequest(role, http.MethodGet, RoleHome(role)); rec.Code != http.StatusOK {
			t.Errorf("%s home %s: status %d", role, RoleHome(role), rec.Code)
		}
	}
}

func TestPanelRootRedirectsToRoleHome(t *testing.T) {
	for _, tc := range []struct{ role, target, want string }{
		{"support", "/admin", "/admin/map"},
		{"support", "/admin?err=failed", "/admin/map?err=failed"},
		{"support", "/app", "/admin/map"},
		{"client", "/admin", "/app"},
		{"admin", "/app", "/admin"},
	} {
		rec := panelRequest(tc.role, http.MethodGet, tc.target)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != tc.want {
			t.Errorf("%s %s: %d %q, want %q", tc.role, tc.target, rec.Code, rec.Header().Get("Location"), tc.want)
		}
	}
	if rec := panelRequest("client", http.MethodGet, "/admin/users"); rec.Code != http.StatusForbidden {
		t.Errorf("client on an admin page: status %d, want 403", rec.Code)
	}
	if rec := panelRequest("api", http.MethodGet, "/admin"); rec.Code != http.StatusForbidden {
		t.Errorf("role without a panel: status %d, want 403", rec.Code)
	}
}

func TestSupportOwnSecurityOnly(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/admin/account", http.StatusOK},
		{http.MethodPost, "/admin/account", http.StatusOK},
		{http.MethodGet, "/admin/2fa", http.StatusOK},
		{http.MethodPost, "/admin/2fa/confirm", http.StatusOK},
		{http.MethodPost, "/admin/2fa/email/start", http.StatusOK},
		{http.MethodGet, "/admin/passkeys/", http.StatusOK},
		{http.MethodDelete, "/admin/passkeys/3", http.StatusOK},
		{http.MethodPost, "/admin/oauth-identities/link/oidc", http.StatusOK},
		{http.MethodGet, "/admin/sessions", http.StatusOK},
		{http.MethodPost, "/admin/sessions/revoke", http.StatusOK},
		{http.MethodPost, "/admin/sessions/revoke-others", http.StatusOK},
		{http.MethodPost, "/admin/settings/session", http.StatusForbidden},
		{http.MethodGet, "/admin/hosts/3/rollups.csv", http.StatusOK},
		{http.MethodPost, "/admin/users/3/reset-2fa", http.StatusForbidden},
		{http.MethodPost, "/admin/hosts/3/delete", http.StatusForbidden},
		{http.MethodPost, "/admin/waf/suppress", http.StatusForbidden},
		{http.MethodGet, "/admin/api-keys", http.StatusForbidden},
		{http.MethodGet, "/admin/settings", http.StatusForbidden},
	} {
		if rec := panelRequest("support", tc.method, tc.path); rec.Code != tc.want {
			t.Errorf("%s %s: status %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}
}
