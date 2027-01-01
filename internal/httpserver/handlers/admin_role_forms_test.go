package handlers

import (
	"bytes"
	"database/sql"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/portal"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
	"github.com/host-yt/caddy-proxy-manager/internal/wafevents"
)

var (
	formTagRe    = regexp.MustCompile(`<form\b[^>]*>`)
	formActionRe = regexp.MustCompile(`\baction="([^"]*)"`)
	pathIDRe     = regexp.MustCompile(`/\d+`)
)

func postForms(page string) []string {
	var out []string
	for _, tag := range formTagRe.FindAllString(page, -1) {
		if !strings.Contains(strings.ToUpper(tag), `METHOD="POST"`) {
			continue
		}
		if m := formActionRe.FindStringSubmatch(tag); m != nil {
			out = append(out, html.UnescapeString(m[1]))
		}
	}
	return out
}

// refused runs the real handler as a plain admin. Handlers that pass the role
// gate may fail on the bare fixture, which is not a refusal.
func refused(fn http.HandlerFunc) (no bool) {
	defer func() { _ = recover() }()
	rec := packagePost(fn, platformSess, "1", url.Values{})
	loc, _ := url.QueryUnescape(rec.Header().Get("Location"))
	return rec.Code == http.StatusForbidden || strings.Contains(loc, "super_admin") || strings.Contains(loc, "super admin")
}

// A plain admin's pages must contain no form whose handler refuses that role.
func TestPlainAdminGetsNoRefusedForms(t *testing.T) {
	tpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	db := openLimitedAdminDB(t)
	h := limitedAdminHandlers(db)
	h.Portal = portal.New(func() *sql.DB { return db })
	h.WAFEvents = wafevents.New(func() *sql.DB { return db })

	handlers := map[string]http.HandlerFunc{
		"/admin/settings/require-2fa":           h.SettingsRequire2FA,
		"/admin/settings/session":               h.SettingsSession,
		"/admin/settings/self-registration":     h.SettingsSelfRegistration,
		"/admin/settings/apidocs":               h.SettingsAPIDocs,
		"/admin/settings/customer-fields":       h.SettingsCustomerFields,
		"/admin/settings/smtp":                  h.SettingsSMTP,
		"/admin/settings/oidc":                  h.SettingsOIDC,
		"/admin/settings/oauth-provider/github": h.SettingsOAuthProvider,
		"/admin/settings/turnstile":             h.SettingsTurnstile,
		"/admin/settings/cloudflare":            h.SettingsCloudflare,
		"/admin/settings/ai":                    h.SettingsAI,
		"/admin/settings/wireguard":             h.SettingsWireguard,
		"/admin/settings/acme":                  h.SettingsACME,
		"/admin/settings/cert-storage":          h.SettingsCertStore,
		"/admin/settings/mtls":                  h.SettingsMTLS,
		"/admin/settings/analytics":             h.SettingsAnalytics,
		"/admin/settings/database/ca":           h.SettingsDatabaseCandidate,
		"/admin/settings/database/tls":          h.SettingsDatabaseEnableTLS,
		"/admin/settings/failover":              h.SettingsFailover,
		"/admin/settings/alert":                 h.SettingsAlert,
		"/admin/settings/alert-channels":        h.SettingsAlertChannels,
		"/admin/settings/geoip":                 h.SettingsGeoIP,
		"/admin/settings/geoip/refresh":         h.SettingsGeoIPRefresh,
		"/admin/settings/sms":                   h.SettingsSMS,
		"/admin/settings/sms/test":              h.SettingsSMSTest,
		"/admin/settings/sms-otp":               h.SettingsSMSOTPAvailable,
		"/admin/settings/sso-jump":              h.SettingsSSOJumpSave,
		"/admin/settings/sso-jump/rotate":       h.SettingsSSOJumpRotate,
		"/admin/settings/banner":                h.SettingsBanner,
		"/admin/settings/instances":             h.SlaveAdd,
		"/admin/settings/instances/1/sync":      h.SlaveSync,
		"/admin/settings/instances/1/delete":    h.SlaveDelete,
		"/admin/branding":                       h.BrandingSave,
		"/admin/access-groups":                  h.AccessGroupsCreate,
		"/admin/users":                          h.UsersCreate,
		"/admin/users/0/scope":                  h.UsersScopeUpdate,
		"/admin/users/1/impersonate":            h.UsersImpersonate,
		"/admin/users/1/toggle":                 h.UsersToggle,
		"/admin/users/1/reset-2fa":              h.UsersReset2FA,
		"/admin/users/1/delete":                 h.UsersDelete,
		"/admin/audit/clear":                    h.AuditClear,
		"/admin/alerts/clear":                   h.AlertsClear,
		"/admin/alerts/test-fire":               h.AlertsTestFire,
		"/admin/waf/events/clear":               h.WAFClearEvents,
		"/admin/deployment":                     h.DeploymentUpdate,
		"/admin/waf/suppress":                   h.WAFSuppressRule,
		"/admin/manual-certs/import":            nil, // refusal depends on the linked route
		"/admin/manual-certs/1/delete":          nil,
		"/admin/saved-filters/audit":            nil,
	}

	pages := func(role string) map[string]any {
		base := baseAdminData{Role: role, CSRF: "csrf", CSPNonce: "nonce", Lang: "en"}
		super := role == "super_admin"
		return map[string]any{
			"settings": settingsPQData{settingsData: settingsData{
				baseAdminData:  base,
				OAuthProviders: []oauthProviderView{{Provider: "github", Label: "GitHub"}},
				Slaves:         []SyncSlaveView{{ID: 1, Name: "s1"}},
			}},
			"access_groups": accessGroupsData{baseAdminData: base, IsSuperAdmin: super,
				Groups: []accessGroupRow{{Group: portal.Group{ID: 1, Name: "global"},
					Members: []portal.Member{{UserID: 1, Email: "a@x"}}}}},
			"users": usersData{baseAdminData: base, CanCreateSuperAdmin: super, CanManageScopes: super,
				Users: []userRow{
					{ID: 1, Role: "client", IsActive: true, CanToggle: true, CanDelete: true},
					{ID: 1, Role: "super_admin", IsActive: true, TOTPEnabled: true, CanToggle: super, CanDelete: super},
				}},
			"audit":        auditData{baseAdminData: base},
			"waf_events":   wafEventsData{baseAdminData: base, CanClear: super},
			"deployment":   deploymentData{baseAdminData: base, CanSwitch: super, Options: []deploymentProfileOption{{}}},
			"alerts":       alertsData{baseAdminData: base},
			"manual_certs": manualCertsData{baseAdminData: base, Certs: []manualCertRow{{ID: 1, Name: "c"}}},
		}
	}

	admin := pages("admin")
	var superSettings bytes.Buffer
	if err := tpls.Render(&superSettings, "settings", pages("super_admin")["settings"]); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"smtp", "oidc", "wireguard", "mtls"} {
		if !strings.Contains(superSettings.String(), `action="/admin/settings/`+p+`"`) {
			t.Errorf("super admin lost the %s form", p)
		}
	}
	var certs bytes.Buffer
	if err := tpls.Render(&certs, "manual_certs", admin["manual_certs"]); err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`name="route_id"[^>]* required`).MatchString(certs.String()) {
		t.Error("plain admin can submit a certificate without a route")
	}
	for page, data := range pages("super_admin") {
		render := func(d any) string {
			var buf bytes.Buffer
			if err := tpls.Render(&buf, page, d); err != nil {
				t.Fatalf("%s: %v", page, err)
			}
			return buf.String()
		}
		offered := map[string]bool{}
		for _, a := range postForms(render(admin[page])) {
			offered[a] = true
		}
		for _, a := range postForms(render(data)) {
			fn, known := handlers[a]
			if !known {
				if pathIDRe.MatchString(a) && strings.HasPrefix(a, "/admin/access-groups/") {
					if offered[a] {
						t.Errorf("plain admin can post to a global group: %s", a)
					}
					continue
				}
				if !strings.HasPrefix(a, "/admin/") {
					continue // layout forms (sign-out, language)
				}
				t.Errorf("%s: no handler listed for %s", page, a)
				continue
			}
			if fn == nil {
				continue
			}
			// Both directions: this also proves refused() detects the gate.
			if no := refused(fn); no == offered[a] {
				t.Errorf("%s %s: refused=%v but shown to plain admin=%v", page, a, no, offered[a])
			}
		}
	}
}
