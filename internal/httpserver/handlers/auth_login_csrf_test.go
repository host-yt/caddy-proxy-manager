package handlers

import (
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func newLoginCSRFHandlers(t *testing.T, secret string) *AuthHandlers {
	t.Helper()
	tpls, err := view.LoadAuthTemplates()
	if err != nil {
		t.Fatal(err)
	}
	st, err := installstate.New(t.TempDir(), strings.Repeat(secret, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &AuthHandlers{
		DB:        func() *sql.DB { return nil },
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Templates: tpls,
		State:     st,
		AppURL:    "http://panel.example.test",
	}
}

func loginCSRFCookieFrom(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == loginCSRFCookie || c.Name == secureLoginCSRFCookie {
			return c
		}
	}
	return nil
}

// postLogin submits an empty password: passing the CSRF gate lands on the 400
// validation error.
func postLogin(h *AuthHandlers, token string, ck *http.Cookie) *httptest.ResponseRecorder {
	return postLoginWithHeaders(h, token, ck, http.Header{"Origin": {h.AppURL}})
}

func postLoginWithHeaders(h *AuthHandlers, token string, ck *http.Cookie, headers http.Header) *httptest.ResponseRecorder {
	form := url.Values{"email": {"a@example.com"}, "password": {""}, "csrf_token": {token}}
	r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	r.Header = headers.Clone()
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if ck != nil {
		r.AddCookie(ck)
	}
	w := httptest.NewRecorder()
	h.LoginSubmit(w, r)
	return w
}

func TestLoginRequiresDoubleSubmitToken(t *testing.T) {
	h := newLoginCSRFHandlers(t, "a")
	w := httptest.NewRecorder()
	h.LoginPage(w, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	ck := loginCSRFCookieFrom(w)
	if ck == nil || ck.Value == "" {
		t.Fatal("login page did not set the login CSRF cookie")
	}
	if ck.Name != loginCSRFCookie || ck.Secure {
		t.Fatalf("HTTP login cannot use cookie %q (Secure=%v)", ck.Name, ck.Secure)
	}
	if !strings.Contains(w.Body.String(), `name="csrf_token" value="`+ck.Value+`"`) {
		t.Fatal("login form does not carry the cookie's token")
	}

	if got := postLogin(h, ck.Value, nil).Code; got != http.StatusForbidden {
		t.Errorf("no cookie: got %d, want 403", got)
	}
	if got := postLogin(h, "forged", ck).Code; got != http.StatusForbidden {
		t.Errorf("mismatched token: got %d, want 403", got)
	}
	if got := postLogin(h, ck.Value, ck).Code; got != http.StatusBadRequest {
		t.Errorf("valid token: got %d, want 400 (past CSRF gate)", got)
	}

	// A second tab reuses the signed token instead of rotating it.
	r := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	r.AddCookie(ck)
	w = httptest.NewRecorder()
	h.LoginPage(w, r)
	if loginCSRFCookieFrom(w) != nil || !strings.Contains(w.Body.String(), `value="`+ck.Value+`"`) {
		t.Error("valid cookie was not reused")
	}
}

// The origin check also applies on HTTP, where __Host- cookies are unavailable.
func TestLoginRejectsOtherOriginsWithValidToken(t *testing.T) {
	h := newLoginCSRFHandlers(t, "a")
	w := httptest.NewRecorder()
	h.LoginPage(w, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	ck := loginCSRFCookieFrom(w)
	if ck == nil {
		t.Fatal("missing login CSRF cookie")
	}
	for _, tc := range []struct {
		name    string
		headers http.Header
		want    int
	}{
		{"same origin", http.Header{"Origin": {"http://panel.example.test"}}, http.StatusBadRequest},
		{"same origin referer", http.Header{"Referer": {"http://panel.example.test/auth/login"}}, http.StatusBadRequest},
		{"sibling origin", http.Header{"Origin": {"http://other.example.test"}}, http.StatusForbidden},
		{"different scheme", http.Header{"Origin": {"https://panel.example.test"}}, http.StatusForbidden},
		{"different port", http.Header{"Origin": {"http://panel.example.test:8080"}}, http.StatusForbidden},
		{"sibling referer", http.Header{"Referer": {"http://other.example.test/auth/login"}}, http.StatusForbidden},
		{"opaque origin", http.Header{"Origin": {"null"}, "Referer": {"http://panel.example.test/auth/login"}}, http.StatusForbidden},
		{"multiple origins", http.Header{"Origin": {"http://panel.example.test", "http://other.example.test"}}, http.StatusForbidden},
		{"missing origin and referer", http.Header{}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := postLoginWithHeaders(h, ck.Value, ck, tc.headers).Code; got != tc.want {
				t.Errorf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func TestHTTPSLoginUsesHostCookieBehindProxy(t *testing.T) {
	h := newLoginCSRFHandlers(t, "a")
	h.AppURL = "https://Panel.example.test:443"
	w := httptest.NewRecorder()
	h.LoginPage(w, httptest.NewRequest(http.MethodGet, "http://backend:8080/auth/login", nil))
	ck := loginCSRFCookieFrom(w)
	if ck == nil || ck.Name != secureLoginCSRFCookie || !ck.Secure || !ck.HttpOnly || ck.Path != "/" || ck.Domain != "" {
		t.Fatalf("expected a Secure host-only login cookie scoped to /, got %#v", ck)
	}
	headers := http.Header{"Origin": {"https://panel.example.test"}}
	if got := postLoginWithHeaders(h, ck.Value, ck, headers).Code; got != http.StatusBadRequest {
		t.Errorf("host cookie: got %d, want 400 (past CSRF gate)", got)
	}
	legacy := &http.Cookie{Name: loginCSRFCookie, Value: ck.Value}
	if got := postLoginWithHeaders(h, ck.Value, legacy, headers).Code; got != http.StatusForbidden {
		t.Errorf("legacy cookie: got %d, want 403", got)
	}
}

// Unsigned proofs and tokens signed with a different key must still fail.
func TestLoginCSRFRejectsUnsignedAndForeignTokens(t *testing.T) {
	h := newLoginCSRFHandlers(t, "a")
	other := newLoginCSRFHandlers(t, "b")
	w := httptest.NewRecorder()
	other.LoginPage(w, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	foreign := loginCSRFCookieFrom(w)

	for name, tok := range map[string]string{
		"unsigned":    strings.Repeat("A", 43),
		"unsigned-86": strings.Repeat("A", 86),
		"other key":   foreign.Value,
	} {
		w := postLogin(h, tok, &http.Cookie{Name: loginCSRFCookie, Value: tok})
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403", name, w.Code)
		}
		fresh := loginCSRFCookieFrom(w)
		if fresh == nil || fresh.Value == tok || !validLoginCSRF(h.loginCSRFKey(), fresh.Value) {
			t.Errorf("%s: 403 did not issue a fresh signed token", name)
		}
	}
}
