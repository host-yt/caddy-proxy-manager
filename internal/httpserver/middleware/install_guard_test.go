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
	r := httptest.NewRequest("POST", "http://localhost:8080/install/start", strings.NewReader(""))
	r.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("loopback without token: want 204, got %d", w.Code)
	}
}

func TestInstallGuardRequiresDirectLoopback(t *testing.T) {
	active := func() bool { return false }
	h := InstallTransportGuard(active, false)(InstallGuard(active, "")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Step", r.URL.Query().Get("step"))
		w.WriteHeader(http.StatusNoContent)
	})))
	for _, tc := range []struct {
		origin, proto, step string
		status              int
	}{
		{"http://panel.example:8080", "https", "welcome", 403},
		{"https://panel.example", "", "welcome", 403},
		{"http://localhost", "https", "welcome", 403},
		{"http://127.0.0.1:8080", "", "db", 204},
		{"http://[::1]:8080", "", "db", 204},
	} {
		for _, method := range []string{"GET", "POST"} {
			path := "/install?step=db"
			if method == "POST" {
				path = "/install/admin"
			}
			r := httptest.NewRequest(method, tc.origin+path, nil)
			r.RemoteAddr = "127.0.0.1:5555"
			r.Header.Set("Origin", tc.origin)
			if tc.proto != "" {
				r.Header.Set("X-Forwarded-Proto", tc.proto)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if method == "GET" && w.Header().Get("Step") != tc.step {
				t.Errorf("GET %s: step = %q, want %q", tc.origin, w.Header().Get("Step"), tc.step)
			}
			if method == "POST" && w.Code != tc.status {
				t.Errorf("POST %s: status = %d, want %d", tc.origin, w.Code, tc.status)
			}
		}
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

// Token-free loopback mode authorises by network position, which a
// cross-site form in the operator's browser inherits: refuse it.
func TestInstallGuardRejectsCrossOriginLoopbackWrite(t *testing.T) {
	srv := InstallGuard(func() bool { return false }, "")(http.HandlerFunc(dummyOK))
	for name, set := range map[string]func(*http.Request){
		"sec-fetch-site": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"origin":         func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
	} {
		r := httptest.NewRequest("POST", "http://127.0.0.1:8080/install/admin", strings.NewReader(""))
		r.RemoteAddr = "127.0.0.1:12345"
		set(r)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: cross-origin loopback POST: want 403, got %d", name, w.Code)
		}
	}
	r := httptest.NewRequest("POST", "http://127.0.0.1:8080/install/admin", strings.NewReader(""))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Origin", "http://127.0.0.1:8080")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("same-origin loopback POST: want 204, got %d", w.Code)
	}
}

// Later wizard steps render saved state (admin email, DB and SMTP hosts):
// an unauthorised reader must only reach the welcome step.
func TestInstallGuardPinsUnauthorisedReadsToWelcome(t *testing.T) {
	var gotStep string
	srv := InstallGuard(func() bool { return false }, "expected-token")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotStep = r.URL.Query().Get("step")
		w.WriteHeader(204)
	}))
	r := httptest.NewRequest("GET", "/install?step=admin", nil)
	srv.ServeHTTP(httptest.NewRecorder(), r)
	if gotStep != "welcome" {
		t.Fatalf("anonymous read: step=%q, want welcome", gotStep)
	}
	r = httptest.NewRequest("GET", "/install?step=admin", nil)
	r.AddCookie(&http.Cookie{Name: "hpg_install_token", Value: "expected-token"})
	srv.ServeHTTP(httptest.NewRecorder(), r)
	if gotStep != "admin" {
		t.Fatalf("authorised read: step=%q, want admin", gotStep)
	}
}
