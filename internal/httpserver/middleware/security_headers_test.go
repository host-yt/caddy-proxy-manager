package middleware

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func serveHeaders(r *http.Request) (http.Header, string) {
	var nonce string
	w := httptest.NewRecorder()
	SecurityHeaders(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { nonce = CSPNonce(r.Context()) })).ServeHTTP(w, r)
	return w.Result().Header, nonce
}

func cspDirectives(t *testing.T, policy string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, d := range strings.Split(policy, ";") {
		f := strings.Fields(d)
		if len(f) == 0 {
			continue
		}
		if _, dup := out[f[0]]; dup {
			t.Fatalf("duplicate directive %s: browsers ignore the second one", f[0])
		}
		out[f[0]] = f[1:]
	}
	return out
}

func TestContentSecurityPolicy(t *testing.T) {
	h, nonce := serveHeaders(httptest.NewRequest(http.MethodGet, "/", nil))
	if len(nonce) < 22 {
		t.Fatalf("nonce %q carries less than 128 bits", nonce)
	}
	csp := cspDirectives(t, h.Get("Content-Security-Policy"))
	for directive, want := range map[string]string{
		"default-src": "'self'", "object-src": "'none'", "frame-ancestors": "'none'",
		"base-uri": "'self'", "form-action": "'self'",
	} {
		if got := strings.Join(csp[directive], " "); got != want {
			t.Errorf("%s = %q, want %q", directive, got, want)
		}
	}
	script := csp["script-src"]
	if !slices.Contains(script, "'self'") || !slices.Contains(script, "'nonce-"+nonce+"'") {
		t.Errorf("script-src %q lacks 'self' or the request nonce", script)
	}
	for _, src := range script {
		if slices.Contains([]string{"'unsafe-inline'", "'unsafe-eval'", "*", "http:", "https:", "data:", "blob:"}, src) {
			t.Errorf("script-src allows %s", src)
		}
	}
	// The CAPTCHA widgets need their vendor in both directives.
	for _, vendor := range []string{"https://challenges.cloudflare.com", "https://*.hcaptcha.com", "https://www.google.com"} {
		if !slices.Contains(script, vendor) || !slices.Contains(csp["frame-src"], vendor) {
			t.Errorf("CAPTCHA vendor %s blocked", vendor)
		}
	}
	if _, second := serveHeaders(httptest.NewRequest(http.MethodGet, "/", nil)); second == nonce {
		t.Error("nonce reused across requests")
	}
	for name, want := range map[string]string{
		"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
		"Referrer-Policy": "strict-origin-when-cross-origin", "Cross-Origin-Opener-Policy": "same-origin",
	} {
		if got := h.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestStrictTransportSecurity(t *testing.T) {
	const want = "max-age=63072000; includeSubDomains"
	plain := httptest.NewRequest(http.MethodGet, "http://panel.example/", nil)
	direct := httptest.NewRequest(http.MethodGet, "http://panel.example/", nil)
	direct.TLS = &tls.ConnectionState{}
	proxied := httptest.NewRequest(http.MethodGet, "http://panel.example/", nil)
	proxied.Header.Set("X-Forwarded-Proto", "https")
	for name, tc := range map[string]struct {
		r    *http.Request
		want string
	}{"plain HTTP": {plain, ""}, "TLS": {direct, want}, "TLS at the proxy": {proxied, want}} {
		if h, _ := serveHeaders(tc.r); h.Get("Strict-Transport-Security") != tc.want {
			t.Errorf("%s: HSTS %q, want %q", name, h.Get("Strict-Transport-Security"), tc.want)
		}
	}
}
