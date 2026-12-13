package handlers

import (
	"crypto/rand"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func TestPanelLoginCredentialFailuresAreIndistinguishable(t *testing.T) {
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "login.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}

	email := strings.ToLower(rand.Text()) + "@example.test"
	const password = "a valid test password"
	const ip = "192.0.2.1"
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	h := newLoginCSRFHandlers(t, "a")
	h.DB = func() *sql.DB { return db }
	if os.Getenv("HPG_TEST_REDIS_ADDR") != "" {
		h.RDB = portalTestRedis(t)
	}
	page := httptest.NewRecorder()
	h.LoginPage(page, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	csrf := loginCSRFCookieFrom(page)
	if csrf == nil {
		t.Fatal("login page did not set the CSRF cookie")
	}

	bodies := make(map[string]string)
	for _, tc := range []struct {
		name, ssoOnly, role, hash, password, reason string
		active                                      bool
	}{
		{"unknown email", "0", "", "", password, "unknown_email", false},
		{"disabled with correct password", "0", "admin", hash, password, "disabled", false},
		{"wrong password", "0", "admin", hash, "wrong", "bad_password", true},
		{"malformed stored hash", "0", "admin", "invalid", password, "bad_password", true},
		{"unknown email in SSO-only mode", "1", "", "", password, "unknown_email", false},
		{"SSO-only with correct password", "1", "client", hash, password, "password_login_disabled", true},
		{"admin password still checked in SSO-only mode", "1", "admin", hash, "wrong", "bad_password", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec("DELETE FROM audit_log WHERE action = 'login.fail'")
			exec("DELETE FROM users WHERE email = ?", email)
			exec("DELETE FROM settings WHERE `key` = 'oidc.password_login_disabled'")
			exec("INSERT INTO settings (`key`, value) VALUES ('oidc.password_login_disabled', ?)", tc.ssoOnly)
			if tc.role != "" {
				exec("INSERT INTO users (email, password_hash, role, is_active) VALUES (?, ?, ?, ?)", email, tc.hash, tc.role, tc.active)
			}

			form := url.Values{"email": {email}, "password": {tc.password}, "csrf_token": {csrf.Value}}
			req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(csrf)
			req.RemoteAddr = ip + ":12345"
			if h.RDB != nil {
				// Each denial must hit the same lockout threshold.
				ctx := req.Context()
				if err := h.RDB.Set(ctx, h.failKeyEmailIP(email, ip), loginFailIPLimit-1, loginFailWindow).Err(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { h.clearFails(ctx, email, ip) })
			}
			w := httptest.NewRecorder()
			h.LoginSubmit(w, req)

			body := w.Body.String()
			if w.Code != http.StatusUnauthorized || !strings.Contains(body, "Invalid email or password.") {
				t.Fatalf("got status %d; want 401 with the generic credential error", w.Code)
			}
			if want, ok := bodies[tc.ssoOnly]; ok && body != want {
				t.Error("response body differs from the unknown-email response under the same policy")
			} else if !ok {
				bodies[tc.ssoOnly] = body
			}
			var meta string
			if err := db.QueryRow("SELECT meta FROM audit_log WHERE action = 'login.fail'").Scan(&meta); err != nil {
				t.Fatal(err)
			}
			if want := `{"reason":"` + tc.reason + `"}`; meta != want {
				t.Errorf("audit meta = %q, want %q", meta, want)
			}
			if h.RDB != nil && (!h.locked(req.Context(), email, ip) || h.emailFailCount(req.Context(), email) != 1) {
				t.Error("failure did not increment both rate limit counters")
			}
		})
	}
}
