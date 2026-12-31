package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/deployment"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

// The menu must not offer a confined admin a page the boundary answers with 403.
func TestNavConfinedLinksPassBoundary(t *testing.T) {
	h := middleware.ResellerAdminBoundary(middleware.ConfinedAdminPaths)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	d := baseAdminData{Role: "admin", Features: deployment.ProfileProvider.Features(), Confined: true}
	n := 0
	for _, a := range d.Nav("") {
		for _, i := range a.Items {
			n++
			r := httptest.NewRequest(http.MethodGet, i.URL, nil)
			r = r.WithContext(middleware.ContextWithSession(r.Context(), &auth.Session{Role: "admin", ResellerID: 7}))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Errorf("%s is in the menu of a confined admin but answers %d", i.URL, w.Code)
			}
		}
	}
	if n < 8 {
		t.Errorf("confined admin sees only %d pages", n)
	}
}

func TestNavByRole(t *testing.T) {
	f := deployment.ProfileProvider.Features()
	urls := func(d baseAdminData) string {
		var b strings.Builder
		for _, a := range d.Nav("") {
			for _, i := range a.Items {
				b.WriteString(i.URL + " ")
			}
		}
		return b.String()
	}
	if got := urls(baseAdminData{Role: "support", Features: f}); got != "/admin/tunnels /admin/map /admin/worldmap /admin/waf " {
		t.Errorf("support menu = %q", got)
	}
	super, admin := urls(baseAdminData{Role: "super_admin", Features: f}), urls(baseAdminData{Role: "admin", Features: f})
	for _, u := range []string{"/admin/resellers ", "/admin/legacy-aliases ", "/admin/deployment ", "/admin/mtls "} {
		if !strings.Contains(super, u) || strings.Contains(admin, u) {
			t.Errorf("%s must be in the super admin menu only", u)
		}
	}
	d := baseAdminData{Role: "admin", Features: f}
	if tabs := d.AreaTabs("certs"); len(tabs) != 3 || !tabs[2].Active {
		t.Errorf("tabs of certs = %+v", tabs)
	}
	if d.AreaTabs("hosts_edit") != nil || d.AreaTabs("dashboard") != nil {
		t.Error("detail and single pages must have no tabs")
	}
	for _, a := range d.Nav("hosts_edit") {
		if a.Active != (a.Key == "hosts") {
			t.Errorf("area %s active = %v on the host editor", a.Key, a.Active)
		}
	}
}

// Every menu entry must pass the router's allow-list of the role that sees it.
func TestNavNeverExceedsRouterAllowLists(t *testing.T) {
	for _, role := range []string{"super_admin", "admin", "reseller", "support"} {
		for _, confined := range []bool{false, true} {
			d := baseAdminData{Role: role, Confined: confined, Features: deployment.ProfileProvider.Features()}
			for _, a := range d.Nav("") {
				for _, i := range a.Items {
					if !middleware.PanelPathVisible(role, confined, i.URL) {
						t.Errorf("%s (confined %v) has a menu link to %s", role, confined, i.URL)
					}
				}
			}
		}
	}
}
