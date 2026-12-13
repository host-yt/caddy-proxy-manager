package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func dummyOK(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }

func TestInstallGuardAllowsGET(t *testing.T) {
	mw := InstallGuard(func() bool { return false }, "")
	srv := mw(http.HandlerFunc(dummyOK))
	r := httptest.NewRequest("GET", "/install", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("want 204, got %d", w.Code)
	}
}

// After install, state-changing /install/* requests must be refused: a
// POST /install/db / /install/admin / /install/caddy re-entry would repoint
// the DB, mint a rogue super_admin, or register a rogue node. Inert reads
// still pass through (they're harmless and handled by the wizard itself).
func TestInstallGuardBlocksStateChangeAfterInstall(t *testing.T) {
	mw := InstallGuard(func() bool { return true }, "")
	srv := mw(http.HandlerFunc(dummyOK))
	r := httptest.NewRequest("POST", "/install/db", strings.NewReader(""))
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("want 404 for POST after install, got %d", w.Code)
	}
}

func TestInstallGuardAllowsGETAfterInstall(t *testing.T) {
	mw := InstallGuard(func() bool { return true }, "")
	srv := mw(http.HandlerFunc(dummyOK))
	r := httptest.NewRequest("GET", "/install", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("GET after install should pass, want 204, got %d", w.Code)
	}
}

func TestInstallGuardLoopbackWhenNoToken(t *testing.T) {
	mw := InstallGuard(func() bool { return false }, "")
	srv := mw(http.HandlerFunc(dummyOK))
	r := httptest.NewRequest("POST", "http://127.0.0.1:8080/install/start", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Origin", "http://127.0.0.1:8080")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("loopback without token: want 204, got %d", w.Code)
	}
}

func TestInstallGuardBlocksNonLoopbackWhenNoToken(t *testing.T) {
	mw := InstallGuard(func() bool { return false }, "")
	srv := mw(http.HandlerFunc(dummyOK))
	r := httptest.NewRequest("POST", "/install/start", strings.NewReader(""))
	r.RemoteAddr = "203.0.113.5:55555"
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("public IP without token: want 403, got %d", w.Code)
	}
}

func TestInstallGuardAcceptsHeaderToken(t *testing.T) {
	mw := InstallGuard(func() bool { return false }, "expected-token")
	srv := mw(http.HandlerFunc(dummyOK))
	r := httptest.NewRequest("POST", "/install/start", strings.NewReader(""))
	r.Header.Set("X-Install-Token", "expected-token")
	r.RemoteAddr = "203.0.113.5:55555"
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("good token: want 204, got %d", w.Code)
	}
}

func TestInstallGuardRejectsBadToken(t *testing.T) {
	mw := InstallGuard(func() bool { return false }, "expected-token")
	srv := mw(http.HandlerFunc(dummyOK))
	r := httptest.NewRequest("POST", "/install/start", strings.NewReader(""))
	r.Header.Set("X-Install-Token", "wrong")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("bad token: want 403, got %d", w.Code)
	}
}

func TestInstallGuardWriteOrigins(t *testing.T) {
	const local = "http://127.0.0.1:8080"
	const panel = "https://panel.example"
	for _, tc := range []struct {
		name, target, origin, fetchSite string
		credential                      string
		proxied, valid                  bool
	}{
		{name: "different host", target: local, origin: "http://other.example:8080"},
		{name: "different port", target: local, origin: "http://127.0.0.1:8081"},
		{name: "different scheme", target: local, origin: "https://127.0.0.1:8080"},
		{name: "opaque origin", target: local, origin: "null"},
		{name: "no origin", target: local},
		{name: "unexpected loopback host", target: "http://other.example:8080", origin: "http://other.example:8080"},
		{name: "IPv6 loopback", target: "http://[::1]:80", origin: "http://[::1]", valid: true},
		{name: "proxied loopback", target: local, origin: "https://127.0.0.1:8080", proxied: true},
		{name: "same site cookie", target: panel, origin: "https://other.panel.example", credential: "cookie"},
		{name: "cookie without origin", target: panel, credential: "cookie"},
		{name: "TLS cookie", target: panel, origin: panel, credential: "cookie", valid: true},
		{name: "proxied TLS cookie", target: "http://panel.example:443", origin: panel, credential: "cookie", proxied: true, valid: true},
		{name: "welcome form", target: panel, origin: panel, credential: "form", valid: true},
		{name: "explicit form automation", target: panel, credential: "form", valid: true},
		{name: "query is not a credential", target: panel, credential: "query"},
		{name: "fetch metadata contradicts origin", target: panel, origin: panel, fetchSite: "same-site", credential: "cookie"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const token = "test-install-token"
			expectedToken := ""
			if tc.credential != "" {
				expectedToken = token
			}
			path := "/install/admin"
			var body string
			switch tc.credential {
			case "form":
				path = "/install/start"
				body = "install_token=" + token
			case "query":
				path += "?install_token=" + token
			}
			r := httptest.NewRequest(http.MethodPost, tc.target+path, strings.NewReader(body))
			r.RemoteAddr = "127.0.0.1:12345"
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.fetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			if tc.proxied {
				r.Header.Set("X-Forwarded-For", "192.0.2.10")
				r.Header.Set("X-Forwarded-Proto", "https")
			}
			if tc.credential == "cookie" {
				r.AddCookie(&http.Cookie{Name: "hpg_install_token", Value: token})
			}

			called := false
			h := InstallGuard(func() bool { return false }, expectedToken)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				dummyOK(w, r)
			}))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			want := http.StatusForbidden
			if tc.valid {
				want = http.StatusNoContent
			}
			if w.Code != want || called != tc.valid {
				t.Fatalf("status = %d, handler called = %v; want %d, %v", w.Code, called, want, tc.valid)
			}
		})
	}
}
