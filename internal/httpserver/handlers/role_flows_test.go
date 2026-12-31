package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/deployment"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
	"github.com/host-yt/caddy-proxy-manager/internal/wafevents"
)

var adminHrefRe = regexp.MustCompile(`href="(/admin[^"?#]*)`)

// No page may show a role a link the router answers with 403.
func TestRolesSeeOnlyLinksTheyCanOpen(t *testing.T) {
	tpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		role     string
		confined bool
	}{
		{"super admin", "super_admin", false},
		{"admin", "admin", false},
		{"scoped admin", "admin", true},
		{"reseller", "reseller", true},
		{"support", "support", false},
	} {
		base := baseAdminData{Role: tc.role, Confined: tc.confined, CSRF: "csrf", CSPNonce: "nonce"}
		base.Features = base.visibleFeatures(deployment.ProfileProvider.Features())
		for page, data := range map[string]any{
			"dashboard": dashboardData{baseAdminData: base, Scoped: tc.confined},
			"worldmap":  worldmapData{baseAdminData: base},
			"ai_chat":   aiChatData{baseAdminData: base},
			"host_logs": hostLogsData{baseAdminData: base},
			"audit":     auditData{baseAdminData: base},
		} {
			if !base.Can(map[string]string{"dashboard": "/admin", "audit": "/admin/audit"}[page]) && (page == "dashboard" || page == "audit") {
				continue // not reachable
			}
			var buf bytes.Buffer
			if err := tpls.Render(&buf, page, data); err != nil {
				t.Fatalf("%s %s: %v", tc.name, page, err)
			}
			links := adminHrefRe.FindAllStringSubmatch(buf.String(), -1)
			if len(links) == 0 {
				t.Fatalf("%s %s: no links rendered", tc.name, page)
			}
			for _, m := range links {
				if !base.Can(m[1]) {
					t.Errorf("%s sees a forbidden link %s on %s", tc.name, m[1], page)
				}
			}
			if !tc.confined && tc.role != "support" && !strings.Contains(buf.String(), `href="/admin/nodes"`) {
				t.Errorf("%s lost the nodes link", tc.name)
			}
		}
	}
}

func TestRedirectWithFlashKeepsMessageAndFilters(t *testing.T) {
	for _, tc := range []struct{ name, method, path, referer, want string }{
		{"fragment", "POST", "/admin/settings#mtls", "", "/admin/settings?flash=ok#mtls"},
		{"list filters", "POST", "/admin/hosts", "http://panel.test/admin/hosts?status=failed&page=2&flash=old&err=old",
			"/admin/hosts?page=2&status=failed&flash=ok"},
		{"target wins", "POST", "/admin/waf?route_id=7", "http://panel.test/admin/waf?route_id=9&severity=high",
			"/admin/waf?route_id=7&severity=high&flash=ok"},
		{"closes edit form and reveal", "POST", "/admin/backups", "http://panel.test/admin/backups?edit=3&show_x=1", "/admin/backups?flash=ok"},
		{"other page", "POST", "/admin/hosts", "http://panel.test/admin/hosts/3/edit?q=x", "/admin/hosts?flash=ok"},
		{"other site", "POST", "/admin/hosts", "http://other.test/admin/hosts?q=x", "/admin/hosts?flash=ok"},
		{"get", "GET", "/admin/hosts", "http://panel.test/admin/hosts?q=x", "/admin/hosts?flash=ok"},
		{"oversized", "POST", "/admin/hosts", "http://panel.test/admin/hosts?q=" + strings.Repeat("x", maxKeptQuery), "/admin/hosts?flash=ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "http://panel.test/x", nil)
			if tc.referer != "" {
				r.Header.Set("Referer", tc.referer)
			}
			rec := httptest.NewRecorder()
			redirectWithFlash(rec, r, tc.path, "ok", "")
			got := rec.Header().Get("Location")
			if rec.Code != http.StatusSeeOther || got != tc.want {
				t.Fatalf("got %d %q, want %q", rec.Code, got, tc.want)
			}
			u, err := url.Parse(got)
			if err != nil || u.Query().Get("flash") != "ok" {
				t.Errorf("message lost in %q", got)
			}
		})
	}
}

// The menu links to the unfiltered WAF page, so it must open for every role
// that sees the link, limited to the caller's clients.
func TestWafReadScopeWithoutRoute(t *testing.T) {
	db := openSearchScopeDB(t)
	h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: slog.New(slog.DiscardHandler),
		AdminScope: adminscope.New(func() *sql.DB { return db })}
	all := wafevents.Filter{}
	if !h.wafReadScope(context.Background(), &auth.Session{UserID: 0, Role: "support"}, &all) || all.Scoped {
		t.Errorf("unrestricted support: %+v", all)
	}
	scoped := wafevents.Filter{}
	if !h.wafReadScope(context.Background(), &auth.Session{UserID: 30, Role: "support"}, &scoped) || !scoped.Scoped || len(scoped.ClientIDs) != 2 {
		t.Errorf("scoped support: %+v", scoped)
	}
	other := wafevents.Filter{RouteID: -1}
	if h.wafReadScope(context.Background(), &auth.Session{UserID: 0, Role: "support"}, &other) {
		t.Error("negative route id accepted")
	}
}
