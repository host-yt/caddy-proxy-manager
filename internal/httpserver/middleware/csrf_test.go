package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

// review 13: CSRF must reject a cookie-authed POST that lacks / mismatches the
// session token, and accept a matching one.
func TestCSRFRejectsMissingToken(t *testing.T) {
	var reached bool
	h := VerifyCSRF(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	sess := &auth.Session{UserID: 1, CSRFToken: "good-token"}

	cases := []struct {
		name       string
		header     string
		wantStatus int
		wantReach  bool
	}{
		{"missing token", "", http.StatusForbidden, false},
		{"wrong token", "bad-token", http.StatusForbidden, false},
		{"correct token", "good-token", http.StatusOK, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reached = false
			req := httptest.NewRequest(http.MethodPost, "/admin/hosts", strings.NewReader(""))
			req = req.WithContext(ContextWithSession(req.Context(), sess))
			if tc.header != "" {
				req.Header.Set("X-CSRF-Token", tc.header)
			}
			rw := httptest.NewRecorder()
			h.ServeHTTP(rw, req)
			if rw.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rw.Code, tc.wantStatus)
			}
			if reached != tc.wantReach {
				t.Fatalf("handler reached = %v, want %v", reached, tc.wantReach)
			}
		})
	}
}

func TestPasskeyCSRFChallengeScope(t *testing.T) {
	sess := &auth.Session{UserID: 1, CSRFToken: "current"}
	h := VerifyCSRF(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("request without a valid token reached the handler")
	}))
	const finish = "/auth/passkey/login/finish"
	for _, tc := range []struct {
		path, site, token, want string
	}{
		{"/auth/passkey/login/begin", "same-origin", "", sess.CSRFToken},
		{finish, "same-origin", "", sess.CSRFToken},
		{finish, "same-origin", "wrong", ""},
		{finish, "cross-site", "", ""},
		{finish, "same-site", "", ""},
		{finish, "", "", ""},
		{"/admin/hosts", "same-origin", "", ""},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, nil)
		req = req.WithContext(ContextWithSession(req.Context(), sess))
		req.Header.Set("Sec-Fetch-Site", tc.site)
		req.Header.Set("X-CSRF-Token", tc.token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || rec.Header().Get("X-CSRF-Token") != tc.want {
			t.Errorf("%s site=%q token=%q: unexpected CSRF response", tc.path, tc.site, tc.token)
		}
		if tc.want != "" && rec.Header().Get("Cache-Control") != "no-store" {
			t.Error("session token response must not be cached")
		}
	}
}

// A GET is a safe method and must pass CSRF untouched even without a token.
func TestCSRFAllowsSafeMethod(t *testing.T) {
	h := VerifyCSRF(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	sess := &auth.Session{UserID: 1, CSRFToken: "good-token"}
	req := httptest.NewRequest(http.MethodGet, "/admin/hosts", nil)
	req = req.WithContext(ContextWithSession(req.Context(), sess))
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", rw.Code)
	}
}

// TestCSRFExemptPathsAndNoSession covers the documented pre-session/bearer-
// auth bypasses: a missing/wrong token must still 403 on a normal admin POST,
// but must NOT block the exempt prefixes (install wizard, /api/*, login) or
// any request that carries no session at all.
func TestCSRFExemptPathsAndNoSession(t *testing.T) {
	sess := &auth.Session{UserID: 1, CSRFToken: "good-token"}

	cases := []struct {
		name     string
		target   string
		withSess bool
	}{
		{"install wizard POST exempt", "/install/step1", true},
		{"api POST exempt (bearer auth)", "/api/v1/hosts", true},
		{"login POST exempt (no session yet)", "/auth/login", true},
		{"forgot-password POST exempt", "/auth/forgot", true},
		{"reset-password POST exempt", "/auth/reset/abc123", true},
		{"no session at all bypasses", "/admin/hosts", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			h := VerifyCSRF(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(""))
			if tc.withSess {
				req = req.WithContext(ContextWithSession(req.Context(), sess))
			}
			// Deliberately no X-CSRF-Token: these paths must pass without one.
			rw := httptest.NewRecorder()
			h.ServeHTTP(rw, req)
			if !called || rw.Code != http.StatusOK {
				t.Fatalf("%s: status = %d, called = %v, want 200/true (exempt path must bypass CSRF)", tc.target, rw.Code, called)
			}
		})
	}

	// Sanity: the same admin path with a session and no token still 403s,
	// proving the exemptions above are path-specific, not a global bypass.
	called := false
	h := VerifyCSRF(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/admin/hosts/new", strings.NewReader(""))
	req = req.WithContext(ContextWithSession(req.Context(), sess))
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusForbidden || called {
		t.Fatalf("non-exempt admin POST without token: status = %d, called = %v, want 403/false", rw.Code, called)
	}
}

// A sibling subdomain is same-site, so it can plant pre-session login / 2FA
// cookies; the browser's Sec-Fetch-Site still tells its POST apart.
func TestRejectCrossSite(t *testing.T) {
	h := RejectCrossSite(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	cases := []struct {
		method, site string
		want         int
	}{
		{http.MethodPost, "same-site", http.StatusForbidden},
		{http.MethodPost, "cross-site", http.StatusForbidden},
		{http.MethodPost, "same-origin", http.StatusOK},
		{http.MethodPost, "none", http.StatusOK},
		{http.MethodPost, "", http.StatusOK}, // curl, old browsers
		{http.MethodGet, "cross-site", http.StatusOK},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, "/auth/login", nil)
		if tc.site != "" {
			req.Header.Set("Sec-Fetch-Site", tc.site)
		}
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		if rw.Code != tc.want {
			t.Errorf("%s Sec-Fetch-Site=%q: got %d, want %d", tc.method, tc.site, rw.Code, tc.want)
		}
	}
}
