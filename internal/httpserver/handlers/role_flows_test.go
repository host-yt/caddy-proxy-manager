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
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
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
		{"scoped support", "support", true},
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

func TestWafPageWithoutRouteIsScoped(t *testing.T) {
	db := wafAPIDB(t)
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role, is_restricted) VALUES (30, 'scoped@t.test', 'x', 'admin', 1), (31, 'full@t.test', 'x', 'admin', 0)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) SELECT 30, s.client_id FROM routes r JOIN services s ON s.id = r.service_id WHERE r.id = 7`,
		`INSERT INTO waf_events (id, route_id, ts, severity, rule_id, action, host, uri)
		   VALUES (4, NULL, '2026-11-02 10:00:00', 'low', '942100', 'detected', 'nohost.example', '/d')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	h := editFormHandlers(t, db)
	h.WAFEvents = wafevents.New(func() *sql.DB { return db })
	h.AdminScope = adminscope.New(func() *sql.DB { return db })
	page := func(uid int64, restricted bool) string {
		r := httptest.NewRequest(http.MethodGet, "/admin/waf", nil)
		rec := httptest.NewRecorder()
		h.WafEvents(rec, r.WithContext(middleware.ContextWithSession(r.Context(),
			&auth.Session{UserID: uid, Role: "admin", Restricted: restricted})))
		if rec.Code != http.StatusOK {
			t.Fatalf("user %d: status %d", uid, rec.Code)
		}
		return rec.Body.String()
	}
	own := page(30, true)
	if !strings.Contains(own, "locked.example") || strings.Contains(own, "x.example") || strings.Contains(own, "nohost.example") {
		t.Error("scoped admin does not see exactly the events of assigned clients")
	}
	all := page(31, false)
	if !strings.Contains(all, "x.example") || !strings.Contains(all, "nohost.example") {
		t.Error("unrestricted admin misses events")
	}
	// Only a super admin may act on an event without a host.
	if strings.Contains(all, "/admin/waf/events/4/ack") || !strings.Contains(all, "/admin/waf/events/1/ack") {
		t.Error("wrong row actions for an admin")
	}
}
