package caddyapi

import (
	"encoding/json"
	"strings"
	"testing"
)

// HPG-001: static_response bodies and Location headers are expanded by Caddy's
// replacer, so a tenant string must not be able to name a provider that reads
// the node's disk, environment or process state.
func TestScreenTenantTemplateAllowList(t *testing.T) {
	for _, bad := range []string{
		"https://x/{file./etc/caddy/secrets.env}",
		"{env.APP_SECRET}",
		"pre-{ENV.APP_SECRET}-post",
		"{system.hostname}",
		"{$APP_SECRET}",
		"{http.vars.anything}",
		"{http.error.status_code}",
		"{http.request.}",
		"{}",
		"X-Session: {http.request.header.Cookie}",
		"{http.request.header.cookie}",
		"{http.request.header.Authorization}",
		"{http.request.cookie.hpg_portal}",
		"{http.request.Cookie.hpg_portal_csrf:fallback}",
		"{header.Cookie}",
		"{cookie.hpg_portal}",
	} {
		if err := ScreenTenantTemplate(bad); err == nil {
			t.Errorf("ScreenTenantTemplate(%q) = nil, want rejection", bad)
		}
	}
	for _, ok := range []string{
		"", "https://example.com/login",
		"https://{http.request.host}{http.request.uri}",
		"/app{http.request.uri.path}",
		"{http.request.header.X-Forwarded-For}",
		"{http.request.header.Cookie-Policy}",
		"{http.request.cookie.lang}",
		"{http.request.remote.host}",
		`literal \{env.APP_SECRET} stays escaped`,
		"unterminated { brace",
	} {
		if err := ScreenTenantTemplate(ok); err != nil {
			t.Errorf("ScreenTenantTemplate(%q) = %v, want nil", ok, err)
		}
	}
}

func TestStoredBasicAuthLiteralBraces(t *testing.T) {
	for _, name := range []string{"alice}", "alice{", "}alice{", `alice\{x}`} {
		if ValidBasicAuthUsername(name) {
			t.Errorf("new username %q should be rejected", name)
		}
		quoted, err := json.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range []Route{
			{BasicAuthUser: name, BasicAuthBcrypt: "hash"},
			{BasicAuthUsers: []BasicAuthUser{{Username: name, Hash: "hash"}}},
		} {
			s := mustJSON(r)
			if strings.Contains(s, "X-Hpg-Quarantine") || !strings.Contains(s, `"http_basic"`) ||
				!strings.Contains(s, `"username":`+string(quoted)) {
				t.Errorf("stored username %q lost its basic auth gate: %s", name, s)
			}
		}
	}
}

func TestBasicAuthUsernameWriteLimit(t *testing.T) {
	name := strings.Repeat("é", 128)
	if !ValidBasicAuthUsername(name) {
		t.Error("rejected a 128-character username")
	}
	if ValidBasicAuthUsername(name + "x") {
		t.Error("accepted a 129-character username")
	}
}

func TestBasicAuthLiteralUsernames(t *testing.T) {
	for _, name := range []string{"", "{x}", "{env.X}", "{http.request.host}", "a:b", "a\nb"} {
		for _, r := range []Route{
			{BasicAuthUser: name, BasicAuthBcrypt: "hash"},
			{BasicAuthUsers: []BasicAuthUser{{Username: "alice", Hash: "hash"}, {Username: name, Hash: "hash"}}},
		} {
			s := mustJSON(r)
			if !strings.Contains(s, "X-Hpg-Quarantine") || strings.Contains(s, "http_basic") || strings.Contains(s, "reverse_proxy") {
				t.Errorf("username %q did not quarantine the route: %s", name, s)
			}
		}
	}
	for _, r := range []Route{
		{BasicAuthUser: "alice", BasicAuthBcrypt: "hash"},
		{BasicAuthUser: "{x}", BasicAuthBcrypt: "old", BasicAuthUsers: []BasicAuthUser{{Username: "alice", Hash: "hash"}}},
	} {
		if s := mustJSON(r); !strings.Contains(s, `"username":"alice"`) {
			t.Errorf("active user missing: %s", s)
		}
	}
}

// A custom error page is HTML: its CSS braces are literal text and must survive,
// while a provider placeholder must come out inert.
func TestNeutralizeTenantTemplate(t *testing.T) {
	in := `<style>body{margin:0}</style><p>{env.APP_SECRET}</p>{http.request.host}`
	out := NeutralizeTenantTemplate(in)
	if !strings.Contains(out, `\{env.APP_SECRET}`) {
		t.Errorf("provider placeholder not neutralized: %s", out)
	}
	if !strings.Contains(out, `\{margin:0}`) {
		t.Errorf("CSS brace must be escaped, not dropped: %s", out)
	}
	if !strings.Contains(out, `{http.request.host}`) || strings.Contains(out, `\{http.request.host}`) {
		t.Errorf("allow-listed placeholder must stay live: %s", out)
	}
	if got := NeutralizeTenantTemplate("no braces here"); got != "no braces here" {
		t.Errorf("plain text changed: %q", got)
	}
}

// A stored redirect naming a file provider must quarantine the route, not be
// published: the response would otherwise echo the file back to the caller.
func TestBuildRouteQuarantinesUnsafeRedirect(t *testing.T) {
	r := Route{
		ID: "91", Hosts: []string{"q.example.com"}, Kind: "redirect",
		RedirectURL: "https://evil.example/{file./etc/caddy/secrets.env}",
	}
	s := mustJSON(r)
	if strings.Contains(s, "{file.") {
		t.Errorf("file provider reached the emitted config\nfull: %s", s)
	}
	if !strings.Contains(s, `"X-Hpg-Quarantine":["placeholder"]`) {
		t.Errorf("unsafe redirect must be quarantined\nfull: %s", s)
	}
	// The same URL without the provider still publishes.
	ok := r
	ok.RedirectURL = "https://example.com/{http.request.uri}"
	if s := mustJSON(ok); !strings.Contains(s, `"Location"`) {
		t.Errorf("allow-listed redirect must still emit\nfull: %s", s)
	}
}

// A credential placeholder stored before saving it was refused must not take
// the site down: it is emptied at render, and the route keeps serving.
func TestBuildRouteEmptiesStoredCredentialPlaceholder(t *testing.T) {
	r := Route{
		ID: "92", Hosts: []string{"c.example.com"}, Kind: "redirect",
		RedirectURL: "https://x.example/{http.request.header.Cookie}{http.request.uri}",
	}
	s := mustJSON(r)
	if strings.Contains(s, "X-Hpg-Quarantine") || !strings.Contains(s, `"Location"`) {
		t.Errorf("route must keep serving its redirect\nfull: %s", s)
	}
	if strings.Contains(strings.ToLower(s), "header.cookie") {
		t.Errorf("credential placeholder reached the emitted config\nfull: %s", s)
	}

	got, fields := StripTenantCredentialPlaceholders(Route{
		Headers: map[string]string{
			"X-Session":                    "a{http.request.cookie.hpg_portal:x}b",
			"{http.request.header.Cookie}": "v",
			"X-Lang":                       "{http.request.cookie.lang}",
		},
		LocationRules: []LocationRule{{Path: "/a", RewriteURI: "/b{http.request.header.Authorization}"}},
	})
	if got.Headers["X-Session"] != "ab" || got.Headers["X-Lang"] != "{http.request.cookie.lang}" ||
		len(got.Headers) != 2 || got.LocationRules[0].RewriteURI != "/b" || len(fields) != 3 {
		t.Errorf("strip: headers=%v rules=%v fields=%v", got.Headers, got.LocationRules, fields)
	}
	if TenantTemplateQuarantine(got) != "" {
		t.Errorf("stripped route must pass the screen: %s", TenantTemplateQuarantine(got))
	}
}

func TestBuildRouteEscapesUnmatchedStoredPathBraces(t *testing.T) {
	r := Route{
		ID: "1", Hosts: []string{"app.example.com"}, UpstreamIP: "10.0.0.1", UpstreamPort: 80,
		PathPrefix: "/api}", SSOProviderURL: "https://sso.example.com", SSOPaths: []string{"/private{/*"},
		PortalProtect: true, PortalDial: "panel:8080", PortalPublicPaths: []string{"/public}x{/*"},
	}
	out := mustJSON(r)
	for _, path := range []string{"/api%7D*", "/private%7B/*", "/public%7Dx%7B/*"} {
		if !strings.Contains(out, path) {
			t.Errorf("missing literal matcher %q: %s", path, out)
		}
	}
	if r.SSOPaths[0] != "/private{/*" || r.PortalPublicPaths[0] != "/public}x{/*" {
		t.Error("rendering changed the stored matchers")
	}
	for _, path := range []string{"/x{", "/x}", "/x%7B{env.X}", "/x}{{http.request.uri}"} {
		if ValidPathMatcher(path) {
			t.Errorf("new write accepted %q", path)
		}
	}
}

func TestBuildRouteQuarantinesStoredPathMatchers(t *testing.T) {
	const path = "/api/{env.X}"
	for name, r := range map[string]Route{
		"prefix":   {PathPrefix: path},
		"external": {PathPrefix: path, External: true, StripPathPrefix: true},
		"location": {LocationRules: []LocationRule{{Path: path, Action: "block"}}},
		"mixed":    {LocationRules: []LocationRule{{Path: "/x}{" + path, Action: "block"}}},
		"sso":      {SSOProviderURL: "https://sso.example.com", SSOPaths: []string{path}},
		"portal":   {PortalProtect: true, PortalDial: "panel:8080", PortalPublicPaths: []string{path}},
	} {
		r.ID, r.Hosts = "1", []string{"app.example.com"}
		r.UpstreamIP, r.UpstreamPort = "10.0.0.1", 80
		out := mustJSON(r)
		if strings.Contains(out, "{env.X}") || !strings.Contains(out, `"X-Hpg-Quarantine":["placeholder"]`) {
			t.Errorf("%s: expected a safe deny route, got %s", name, out)
		}
		if r.PathPrefix != "" && !strings.Contains(out, "/api/%7Benv.X%7D") {
			t.Errorf("%s: deny lost its path scope", name)
		}
	}
}

// Every other tenant string that ends up in a replacer-expanded position.
func TestTenantTemplateQuarantineCoversAllSinks(t *testing.T) {
	leak := "{file./etc/caddy/secrets.env}"
	for name, r := range map[string]Route{
		"geo redirect":     {GeoRedirectURL: leak},
		"custom header":    {Headers: map[string]string{"X-Leak": leak}},
		"header name":      {Headers: map[string]string{leak: "v"}},
		"host header":      {UpstreamHostHeader: leak},
		"location rewrite": {LocationRules: []LocationRule{{Path: "/a", RewriteURI: leak}}},
		"location redirect": {LocationRules: []LocationRule{{Path: "/a", Action: "redirect",
			RedirectURL: leak}}},
		"rate key": {RateLimitKey: leak},
	} {
		if TenantTemplateQuarantine(r) == "" {
			t.Errorf("%s: unsafe placeholder was not quarantined", name)
		}
	}
	if reason := TenantTemplateQuarantine(Route{
		RedirectURL: "https://{http.request.host}/x",
		Headers:     map[string]string{"X-Fwd": "{http.request.scheme}"},
	}); reason != "" {
		t.Errorf("allow-listed placeholders must pass: %s", reason)
	}
}

// The maintenance page is a static_response body: a tenant's own HTML goes
// through the replacer too.
func TestMaintenanceBodyNeutralizesTenantHTML(t *testing.T) {
	r := Route{
		ID: "92", Hosts: []string{"m.example.com"}, MaintenanceMode: true,
		CustomErrorOverride: true,
		CustomErrorHTML:     `<style>b{color:red}</style>{file./etc/hostname}`,
	}
	s := mustJSON(r)
	if strings.Contains(s, `{file.`) && !strings.Contains(s, `\\{file.`) {
		t.Errorf("file provider left live in the maintenance body\nfull: %s", s)
	}
	// And the branded fallback path: the operator message is tenant text too.
	m := Route{ID: "93", Hosts: []string{"m2.example.com"}, MaintenanceMode: true,
		MaintenanceMessage: "back soon {env.APP_SECRET}"}
	if s := mustJSON(m); strings.Contains(s, `{env.`) && !strings.Contains(s, `\\{env.`) {
		t.Errorf("file provider left live in the branded body\nfull: %s", s)
	}
}

// Branding is spliced into the page's <style> block and into href/src, neither
// of which html-escaping alone makes safe.
func TestErrorPageBrandingIsNotAnInjectionPoint(t *testing.T) {
	page := renderErrorPage(503, "t", "m", ErrorBranding{
		BgColor:  "#000;}</style><script>alert(1)</script><style>{",
		LogoLink: "javascript:alert(1)",
		Brand:    "acme",
	})
	if strings.Contains(page, "<script>") {
		t.Errorf("background colour escaped the style block:\n%s", page)
	}
	if strings.Contains(page, "javascript:") {
		t.Errorf("logo link kept a script URL:\n%s", page)
	}
	if ok := renderErrorPage(503, "t", "m", ErrorBranding{BgColor: "rgb(10, 20, 30)"}); !strings.Contains(ok, "rgb(10, 20, 30)") {
		t.Error("a legitimate CSS colour must survive")
	}
	for _, u := range []string{"/static/logo.png", "logo.png", "https://cdn.example/l.svg"} {
		if got := safeAssetURL(u); got != u {
			t.Errorf("safeAssetURL(%q) = %q, want it kept", u, got)
		}
	}
	for _, u := range []string{"javascript:alert(1)", "data:text/html,x", "//evil.example/l.png"} {
		if got := safeAssetURL(u); got != "" {
			t.Errorf("safeAssetURL(%q) = %q, want it dropped", u, got)
		}
	}
}

// HPG-006: the rewrite that turns the auth SUBREQUEST into a GET must live
// inside the verifier's reverse_proxy. A standalone rewrite handler changes the
// method of the real request, so the backend sees a GET for every POST.
func TestForwardAuthKeepsDownstreamMethod(t *testing.T) {
	for name, r := range map[string]Route{
		"portal": {ID: "94", Hosts: []string{"p.example.com"}, UpstreamIP: "10.0.0.9",
			UpstreamPort: 8080, PortalProtect: true, PortalDial: "app:8080"},
		"external sso": {ID: "95", Hosts: []string{"s.example.com"}, UpstreamIP: "10.0.0.9",
			UpstreamPort: 8080, SSOProviderURL: "https://idp.example.com", SSOStrictMode: true},
	} {
		var doc any
		if err := json.Unmarshal([]byte(mustJSON(r)), &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if h := findMethodRewriteHandler(doc); h != "" {
			t.Errorf("%s: standalone rewrite changes the real request method: %s", name, h)
		}
		if !strings.Contains(mustJSON(r), `"rewrite":{"method":"GET"`) {
			t.Errorf("%s: verifier proxy must carry the rewrite itself\nfull: %s", name, mustJSON(r))
		}
	}
}

// findMethodRewriteHandler returns the first `{"handler":"rewrite","method":...}`
// object in the emitted tree - the shape that rewrites the REAL request.
func findMethodRewriteHandler(v any) string {
	switch t := v.(type) {
	case map[string]any:
		if t["handler"] == "rewrite" && t["method"] != nil {
			b, _ := json.Marshal(t)
			return string(b)
		}
		for _, vv := range t {
			if got := findMethodRewriteHandler(vv); got != "" {
				return got
			}
		}
	case []any:
		for _, vv := range t {
			if got := findMethodRewriteHandler(vv); got != "" {
				return got
			}
		}
	}
	return ""
}
