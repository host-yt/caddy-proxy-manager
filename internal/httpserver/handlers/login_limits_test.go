package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/captcha"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/portal"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/oauth2x"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func submitPanelPassword(h *AuthHandlers, email, password string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	token := h.loginCSRFToken(w, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	form := url.Values{"email": {email}, "password": {password}, "csrf_token": {token}}
	r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(loginCSRFCookieFrom(w))
	rec := httptest.NewRecorder()
	h.LoginSubmit(rec, r)
	return rec
}

func TestLoginInputLimits(t *testing.T) {
	h := newLoginCSRFHandlers(t, "a")
	p := &PortalHandlers{DB: h.DB, Auth: h}
	for _, tc := range []struct {
		email, password string
		want            int
	}{
		{strings.Repeat("x", 255), "pw", http.StatusBadRequest},
		{strings.Repeat("x", 1<<20), "pw", http.StatusRequestEntityTooLarge},
		{"a@example.com", strings.Repeat("x", 64<<10), http.StatusRequestEntityTooLarge},
	} {
		if got := submitPanelPassword(h, tc.email, tc.password).Code; got != tc.want {
			t.Errorf("panel status %d, want %d", got, tc.want)
		}
		rec := httptest.NewRecorder()
		p.LoginSubmit(rec, portalPost(portalLoginPath, url.Values{"email": {tc.email}, "password": {tc.password}}))
		if rec.Code != tc.want {
			t.Errorf("portal status %d, want %d", rec.Code, tc.want)
		}
		for _, k := range []string{h.failKeyEmail(tc.email), h.failKeyEmailIP(tc.email, "2001:db8::1")} {
			if len(k) >= 128 || strings.Contains(k, tc.email) {
				t.Errorf("unexpected login key of length %d", len(k))
			}
		}
	}
}

func TestLoginCaptchaPanelOnly(t *testing.T) {
	db := portalVerifyDB(t)
	h := newLoginCSRFHandlers(t, "a")
	h.DB = func() *sql.DB { return db }
	h.Captcha = captcha.New("turnstile", "test")
	h.Captcha.SetSiteKey("public-test")
	const email = "unknown@example.com"
	rec := submitPanelPassword(h, email, "wrong")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Captcha verification failed.") ||
		!strings.Contains(rec.Body.String(), `data-sitekey="public-test"`) {
		t.Fatalf("panel CAPTCHA: %d %s", rec.Code, rec.Body.String())
	}

	p := &PortalHandlers{DB: h.DB, Auth: h, Logger: h.Logger}
	page := httptest.NewRecorder()
	p.LoginPage(page, httptest.NewRequest(http.MethodGet, "https://tenant.example"+portalLoginPath, nil))
	failure := httptest.NewRecorder()
	p.LoginSubmit(failure, portalPost(portalLoginPath, url.Values{"email": {email}, "password": {"wrong"}}))
	if page.Code != http.StatusOK || failure.Code != http.StatusUnauthorized {
		t.Fatalf("portal GET %d, POST %d", page.Code, failure.Code)
	}
	for _, response := range []*httptest.ResponseRecorder{page, failure} {
		body := response.Body.String()
		if strings.Contains(body, "turnstile") || strings.Contains(body, "data-sitekey") {
			t.Fatalf("portal rendered CAPTCHA: %s", body)
		}
	}
}

func TestPasswordLoginPolicyInTransaction(t *testing.T) {
	_, db := registerTestHandlers(t, "password-policy.db")
	ctx := context.Background()
	const key = "oidc.password_login_disabled"
	packageExec(t, db, store.UpsertSettingSQL(), key, "0", 0)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, store.UpsertSettingSQL(), key, "1", 0); err != nil {
		t.Fatal(err)
	}
	if allowed, err := passwordLoginAllowed(ctx, tx, "client"); err != nil || allowed {
		t.Fatalf("client with pending SSO-only policy: allowed=%v err=%v", allowed, err)
	}
	if allowed, err := passwordLoginAllowed(ctx, tx, "admin"); err != nil || !allowed {
		t.Fatalf("admin with pending SSO-only policy: allowed=%v err=%v", allowed, err)
	}
	if allowed, err := passwordLoginAllowed(ctx, tx, "super_admin"); err != nil || !allowed {
		t.Fatalf("super_admin with pending SSO-only policy: allowed=%v err=%v", allowed, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if allowed, err := passwordLoginAllowed(ctx, db, "client"); err != nil || !allowed {
		t.Fatalf("client after rollback: allowed=%v err=%v", allowed, err)
	}
}

func TestPortalPasswordRequiresOriginalSession(t *testing.T) {
	h, db := registerTestHandlers(t, "portal-session.db")
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, password_set, role, is_active, session_binding)
		VALUES (42, 'client@example.test', '', 0, 'client', 1, 'binding-a')`)
	packageExec(t, db, `INSERT INTO oauth_identities (user_id, provider, issuer, subject)
		VALUES (42, 'oidc', 'https://idp.example.test', 'client-42')`)
	set := func(current, original, binding string) error {
		sess := &auth.Session{UserID: 42, Role: "client", CSRFToken: current, Binding: binding}
		return h.setPortalPassword(t.Context(), sess, original, "https://idp.example.test", "client-42", "fixture-hash")
	}
	for _, tc := range []struct{ current, original, binding string }{
		{"", "", "binding-a"},
		{"session-a", "", "binding-a"},
		{"session-b", "session-a", "binding-a"},
		{"session-a", "session-a", "binding-b"},
	} {
		if err := set(tc.current, tc.original, tc.binding); !errors.Is(err, auth.ErrUserGone) {
			t.Errorf("expected session rejection for %+v, got %v", tc, err)
		}
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE id = 42 AND password_set = 0 AND password_hash = ''") != 1 {
		t.Fatal("rejected session changed the password")
	}
	token, err := auth.CreateResetToken(t.Context(), db, 42, "")
	if err != nil {
		t.Fatal(err)
	}
	packageExec(t, db, "CREATE TRIGGER hold_reset BEFORE UPDATE ON password_resets BEGIN SELECT RAISE(ABORT, 'busy'); END")
	if err := set("session-a", "session-a", "binding-a"); err == nil {
		t.Fatal("password setup succeeded without invalidating the reset link")
	}
	packageExec(t, db, "DROP TRIGGER hold_reset")
	if err := set("session-a", "session-a", "binding-a"); err != nil {
		t.Fatalf("original session rejected: %v", err)
	}
	if _, err := auth.ConsumeResetToken(t.Context(), db, token); !errors.Is(err, auth.ErrResetTokenInvalid) {
		t.Fatalf("reset link after password setup: %v", err)
	}
	if err := set("session-a", "session-a", "binding-a"); err == nil {
		t.Fatal("portal setup overwrote an existing password")
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE id = 42 AND password_set = 1 AND password_hash = 'fixture-hash'") != 1 {
		t.Fatal("original session failed to set the password")
	}
}

func TestPortalPasswordPolicy(t *testing.T) {
	f := newSMSPortalFixture(t, "policy@example.com")
	ctx := context.Background()
	h := f.h.Auth
	const ip = "192.0.2.1"
	h.clearFails(ctx, f.email, ip)
	defer h.clearFails(ctx, f.email, ip)
	if _, err := f.db.Exec("UPDATE users SET sms_otp_enabled = 0 WHERE id = ?", f.uid); err != nil {
		t.Fatal(err)
	}
	h.Captcha = captcha.New("turnstile", "test")
	h.Captcha.SetSiteKey("public-test")
	if _, err := f.db.Exec(store.UpsertSettingSQL(), "oidc.password_login_disabled", "1", 0); err != nil {
		t.Fatal(err)
	}
	f.h.OAuth2X = &oauth2x.Service{DB: f.h.DB}
	packageExec(t, f.db, "INSERT INTO oauth_providers (provider, enabled, client_id) VALUES ('github', 0, 'test')")
	for _, enabled := range []int{0, 1} {
		packageExec(t, f.db, "UPDATE oauth_providers SET enabled = ?", enabled)
		login := f.login()
		session := cookieNamed(login, portalCookie)
		if login.Code != http.StatusSeeOther || session == nil {
			t.Fatalf("password login without a usable portal OAuth provider: %d", login.Code)
		}
		defer f.rdb.Del(ctx, portalSessPrefix+session.Value)
	}

	packageExec(t, f.db, "UPDATE users SET password_set = 0 WHERE id = ?", f.uid)
	packageExec(t, f.db, "INSERT INTO oauth_identities (user_id, provider, issuer, subject) VALUES (?, 'oidc', 'issuer', 'sub')", f.uid)
	sess := &auth.Session{UserID: f.uid, Role: "client", CSRFToken: "session"}
	for _, secret := range []any{nil, "invalid ciphertext"} {
		packageExec(t, f.db, "UPDATE oauth_providers SET client_secret = ?, is_encrypted = 1", secret)
		if !canSetPortalPassword(ctx, f.db, sess, f.h.OAuth2X) {
			t.Fatal("unusable social login blocked password setup")
		}
	}
	packageExec(t, f.db, "UPDATE oauth_providers SET client_secret = 'test', is_encrypted = 0")
	if canSetPortalPassword(ctx, f.db, sess, f.h.OAuth2X) {
		t.Fatal("configured social login allowed password setup")
	}
	packageExec(t, f.db, "UPDATE users SET password_set = 1 WHERE id = ?", f.uid)
	rec := httptest.NewRecorder()
	f.h.LoginSubmit(rec, portalPost(portalLoginPath, url.Values{"email": {f.email}, "password": {"wrong"}}))
	if rec.Code != http.StatusUnauthorized || h.emailFailCount(ctx, f.email) != 1 {
		t.Fatalf("portal failure did not reach panel budget: %d", rec.Code)
	}
	rec = f.login()
	if rec.Code != http.StatusForbidden || cookieNamed(rec, portalCookie) != nil ||
		!strings.Contains(rec.Body.String(), "Password login disabled") || !strings.Contains(rec.Body.String(), "/hpg-portal/oauth/github") {
		t.Fatalf("expected SSO-only refusal with GitHub enabled: %d", rec.Code)
	}
	if _, err := f.db.Exec("UPDATE users SET role = 'admin' WHERE id = ?", f.uid); err != nil {
		t.Fatal(err)
	}
	rec = f.login()
	adminSession := cookieNamed(rec, portalCookie)
	if rec.Code != http.StatusSeeOther || adminSession == nil || h.emailFailCount(ctx, f.email) != 0 {
		t.Fatalf("admin login: %d", rec.Code)
	}
	defer f.rdb.Del(ctx, portalSessPrefix+adminSession.Value)
}

func TestPortalLoginStrictIPLimit(t *testing.T) {
	f := newSMSPortalFixture(t, "strict-portal@example.com")
	h := f.h.Auth
	h.Captcha = captcha.New("turnstile", "test")
	ctx := context.Background()
	const ip, other = "192.0.2.1", "192.0.2.2"
	defer h.clearFails(ctx, f.email, ip)
	defer h.clearFails(ctx, f.email, other)
	h.clearFails(ctx, f.email, other)
	if err := f.rdb.Set(ctx, h.failKeyEmail(f.email), loginFailMaxEmail-1, loginFailWindow).Err(); err != nil {
		t.Fatal(err)
	}
	if err := f.rdb.Set(ctx, h.failKeyEmailIP(f.email, ip), portalStrictIPLimit, loginFailWindow).Err(); err != nil {
		t.Fatal(err)
	}
	// Below the threshold the normal limit still applies. This failure
	// brings the shared count to the threshold.
	rec := httptest.NewRecorder()
	f.h.LoginSubmit(rec, portalPost(portalLoginPath, url.Values{"email": {f.email}, "password": {"wrong"}}))
	if rec.Code != http.StatusUnauthorized || h.emailFailCount(ctx, f.email) != loginFailMaxEmail {
		t.Fatalf("before threshold: %d", rec.Code)
	}
	if rec = f.login(); rec.Code != http.StatusTooManyRequests || h.locked(ctx, f.email, ip) {
		t.Fatalf("expected only the portal to limit this IP: %d", rec.Code)
	}

	r := portalPost(portalLoginPath, url.Values{"email": {f.email}, "password": {portalTestPassword}})
	r.RemoteAddr = other + ":1234"
	rec = httptest.NewRecorder()
	start := time.Now()
	f.h.LoginSubmit(rec, r)
	if elapsed := time.Since(start); elapsed < loginFailDelay || cookieNamed(rec, portal2FACookie) == nil {
		t.Fatalf("expected delayed 2FA challenge for another IP: %d after %v", rec.Code, elapsed)
	}
	if h.emailFailCount(ctx, f.email) != 0 {
		t.Fatal("successful password did not clear the shared email counter")
	}
}

func TestLoginDelayHonorsCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
		defer cancel()
		start := time.Now()
		status, _ := (&AuthHandlers{}).verifyLoginPassword(ctx, auth.PanelPasswords, "a@example.com", "192.0.2.1", "", "pw", true)
		if status != http.StatusServiceUnavailable || time.Since(start) != time.Millisecond {
			t.Fatalf("cancelled delay: status %d after %v", status, time.Since(start))
		}
	})
}

func TestLoginRejectsAccentOnlyMatch(t *testing.T) {
	db := openTestDBHandlers(t)
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	h := newLoginCSRFHandlers(t, "a")
	h.DB = func() *sql.DB { return db }
	h.RDB = portalTestRedis(t)
	p := &PortalHandlers{DB: h.DB, Auth: h, Portal: portal.New(h.DB), RDB: h.RDB, Logger: h.Logger}
	uid, email, cleanup := insertEpochTestUser(t, db, "client")
	defer cleanup()
	hash, err := auth.HashPassword(portalTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE users SET password_hash = ? WHERE id = ?", hash, uid); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const ip = "192.0.2.1"
	variant := "é" + email[1:]
	defer h.clearFails(ctx, email, ip)
	defer h.clearFails(ctx, variant, ip)
	portalSubmit := func(address string) int {
		rec := httptest.NewRecorder()
		p.LoginSubmit(rec, portalPost(portalLoginPath, url.Values{"email": {address}, "password": {portalTestPassword}}))
		return rec.Code
	}
	// Even the real password cannot sign in using a collation alias.
	if submitPanelPassword(h, variant, portalTestPassword).Code != http.StatusUnauthorized || portalSubmit(variant) != http.StatusUnauthorized {
		t.Fatal("accent variant did not behave like an unknown address")
	}
	if h.emailFailCount(ctx, variant) != 2 || h.emailFailCount(ctx, email) != 0 {
		t.Fatal("accent variant shared the stored address counter")
	}
	for i := 2; i < loginFailIPLimit; i++ {
		h.recordFail(ctx, variant, ip)
	}
	if portalSubmit(variant) != http.StatusTooManyRequests || submitPanelPassword(h, variant, "wrong").Code != http.StatusTooManyRequests {
		t.Fatal("variant lockout missing on one of the forms")
	}
	if submitPanelPassword(h, strings.ToUpper(email), "wrong").Code != http.StatusUnauthorized || h.emailFailCount(ctx, email) != 1 {
		t.Fatal("variant lockout affected the real address")
	}
}

func TestLoginFailureIPv6Prefix(t *testing.T) {
	h := &AuthHandlers{}
	const email = "test@example.com"
	key := h.failKeyEmailIP(email, "2001:db8::1")
	if key != h.failKeyEmailIP(email, "2001:db8::ffff") || key == h.failKeyEmailIP(email, "2001:db8:0:1::1") {
		t.Fatal("expected one failure bucket per IPv6 /64")
	}
}

func TestConcurrentPortalPasswords(t *testing.T) {
	f := newSMSPortalFixture(t, "parallel@example.com")
	const clients = 4
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, clients)
	for i := range clients {
		go func() {
			r := portalPost(portalLoginPath, url.Values{"email": {f.email}, "password": {portalTestPassword}})
			r.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", i+1)
			rec := httptest.NewRecorder()
			<-start
			f.h.LoginSubmit(rec, r)
			results <- rec
		}()
	}
	close(start)
	for range clients {
		rec := <-results
		if c := cookieNamed(rec, portal2FACookie); c != nil {
			f.rdb.Del(context.Background(), portal2FARedisPfx+c.Value)
		} else {
			t.Errorf("concurrent login: status %d, no challenge", rec.Code)
		}
	}
}

func TestPublicAuthFormLimit(t *testing.T) {
	h, p := &AuthHandlers{}, &PortalHandlers{}
	for path, handler := range map[string]http.HandlerFunc{
		"/auth/forgot":         h.ForgotSubmit,
		"/auth/reset":          h.ResetSubmit,
		"/auth/register":       h.RegisterSubmit,
		"/auth/verify":         h.VerifyEmailSubmit,
		"/auth/2fa":            h.TOTPVerify,
		"/auth/2fa/send":       h.TwoFASend,
		"/auth/sms-otp":        h.SMSOTPVerify,
		"/auth/email-otp":      h.EmailOTPVerify,
		"/hpg-portal/2fa":      p.Portal2FASubmit,
		"/hpg-portal/2fa/send": p.Portal2FASend,
		"/hpg-portal/logout":   p.Logout,
	} {
		for _, signedIn := range []bool{false, true} {
			r := portalPost(path, url.Values{"code": {strings.Repeat("x", 64<<10)}})
			r.ContentLength = -1
			if signedIn {
				r = r.WithContext(middleware.ContextWithSession(r.Context(), &auth.Session{CSRFToken: "tok"}))
			}
			rec := httptest.NewRecorder()
			middleware.VerifyCSRF(handler).ServeHTTP(rec, r)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Errorf("%s signedIn=%v: status %d", path, signedIn, rec.Code)
			}
		}
	}
}

func TestPasswordThrottleResponse(t *testing.T) {
	h := &AuthHandlers{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	var message string
	for _, hash := range []string{"", "invalid"} {
		status, msg := h.checkLoginPassword(ctx, r, "a@example.com", "192.0.2.1", hash, "pw")
		if status != http.StatusTooManyRequests || msg == "" || (message != "" && message != msg) {
			t.Fatalf("throttled password: %d %q", status, msg)
		}
		message = msg
	}
}

func TestLoginMethodPasswordConfirmation(t *testing.T) {
	f := newSMSPortalFixture(t, "confirm-method@example.com")
	packageExec(t, f.db, "UPDATE users SET password_set = 1 WHERE id = ?", f.uid)
	h := f.h.Auth
	ctx := context.Background()
	const ip = "192.0.2.87"
	h.clearFails(ctx, f.email, ip)
	defer h.clearFails(ctx, f.email, ip)
	sess := &auth.Session{UserID: f.uid, Email: f.email, Role: "client", CSRFToken: "tok"}
	confirm := func(proof string, wantOK bool, wantStatus int, wantBody string) {
		t.Helper()
		form := url.Values{"confirmation": {proof}}
		req := httptest.NewRequest(http.MethodPost, "/app/passkeys/register/begin", strings.NewReader(form.Encode()))
		req.RemoteAddr = ip + ":1234"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(middleware.ContextWithSession(req.Context(), sess))
		rec := httptest.NewRecorder()
		ok := h.confirmLoginMethod(req.Context(), rec, req, "passkey")
		if ok != wantOK || rec.Code != wantStatus || rec.Body.String() != wantBody {
			t.Errorf("confirmation returned ok=%v status=%d, expected ok=%v status=%d and fixed response body", ok, rec.Code, wantOK, wantStatus)
		}
	}

	confirm("wrong<confirmation>", false, http.StatusUnauthorized, "Invalid email or password.\n")
	if err := auth.PanelPasswords.WithSlot(ctx, ip, func() error {
		confirm(portalTestPassword, false, http.StatusTooManyRequests, "Sign-in is busy. Please try again.\n")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	confirm(portalTestPassword, true, http.StatusOK, "")
}

func TestUnknownLoginCountsOnBothForms(t *testing.T) {
	h := newLoginCSRFHandlers(t, "a")
	h.RDB = portalTestRedis(t)
	db := portalVerifyDB(t)
	h.DB = func() *sql.DB { return db }
	p := &PortalHandlers{DB: h.DB, Auth: h, Portal: portal.New(h.DB), RDB: h.RDB, Logger: h.Logger}
	const email, ip = "unknown-login@example.com", "192.0.2.1"
	ctx := context.Background()
	h.clearFails(ctx, email, ip)
	defer h.clearFails(ctx, email, ip)
	rec := httptest.NewRecorder()
	p.LoginSubmit(rec, portalPost(portalLoginPath, url.Values{"email": {email}, "password": {"wrong"}}))
	if rec.Code != http.StatusUnauthorized || submitPanelPassword(h, email, "wrong").Code != http.StatusUnauthorized {
		t.Fatal("expected a generic password failure on both forms")
	}
	for _, key := range []string{h.failKeyEmail(email), h.failKeyEmailIP(email, ip)} {
		if n, err := h.RDB.Get(ctx, key).Int(); err != nil || n != 2 {
			t.Fatalf("counter %q: %d %v", key, n, err)
		}
	}
}
