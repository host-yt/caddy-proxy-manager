package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/portal"
)

func portalTestRedis(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("HPG_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("HPG_TEST_REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Skipf("redis unavailable: %v", err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb
}

func portalPost(path string, form url.Values, cookies ...*http.Cookie) *http.Request {
	form.Set("csrf_token", "tok")
	r := httptest.NewRequest(http.MethodPost, "https://app.example"+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: portalCSRFCookie, Value: "tok"})
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

func cookieNamed(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	res := rec.Result()
	defer res.Body.Close()
	for _, c := range res.Cookies() {
		if c.Name == name && c.Value != "" {
			return c
		}
	}
	return nil
}

const portalTestPassword = "correct horse"

// smsPortalFixture is an SMS-only portal user plus handlers wired to a real
// Redis and a migrated SQLite database.
type smsPortalFixture struct {
	h     *PortalHandlers
	rdb   *redis.Client
	db    *sql.DB
	uid   int64
	email string
}

func newSMSPortalFixture(t *testing.T, email string) *smsPortalFixture {
	t.Helper()
	rdb := portalTestRedis(t)
	db := portalVerifyDB(t)
	hash, err := auth.HashPassword(portalTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	res, err := db.Exec(`INSERT INTO users (email, password_hash, role, full_name, is_active, sms_otp_enabled, phone_e164)
		VALUES (?, ?, 'client', 'S', 1, 1, '+48500000000')`, email, hash)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := res.LastInsertId()
	_ = rdb.Del(context.Background(), "hpg:2fa:fail:"+itoa64(uid)).Err()
	dbf := func() *sql.DB { return db }
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := &PortalHandlers{
		DB: dbf, RDB: rdb, Logger: logger, Portal: portal.New(dbf),
		Auth: &AuthHandlers{DB: dbf, RDB: rdb, Logger: logger},
	}
	return &smsPortalFixture{h: h, rdb: rdb, db: db, uid: uid, email: email}
}

// login submits the password and returns the response.
func (f *smsPortalFixture) login() *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.h.LoginSubmit(rec, portalPost("/hpg-portal/login", url.Values{"email": {f.email}, "password": {portalTestPassword}, "back": {"/"}}))
	return rec
}

// challenge logs in and returns the pending 2FA challenge cookie.
func (f *smsPortalFixture) challenge(t *testing.T) *http.Cookie {
	t.Helper()
	rec := f.login()
	c := cookieNamed(rec, portal2FACookie)
	if c == nil {
		t.Fatalf("no 2FA challenge: status %d", rec.Code)
	}
	return c
}

// bindSMSCode stores code "654321" for the challenge as if it had been sent.
// edit may change the stored state; ttl 0 stores it without expiry.
func (f *smsPortalFixture) bindSMSCode(t *testing.T, challenge *http.Cookie, edit func(*portal2FAState), ttl time.Duration) {
	t.Helper()
	ctx := context.Background()
	ticket, err := auth.StoreSMSOTP(ctx, f.rdb, f.uid, "654321")
	if err != nil {
		t.Fatal(err)
	}
	_, st := f.h.loadPortal2FA(ctx, portalPost("/", url.Values{}, challenge))
	if st == nil {
		t.Fatal("challenge missing")
	}
	st.OTPMethod, st.OTPTicket = "sms", ticket
	if edit != nil {
		edit(st)
	}
	b, _ := json.Marshal(st)
	if err := f.rdb.Set(ctx, portal2FARedisPfx+challenge.Value, b, ttl).Err(); err != nil {
		t.Fatal(err)
	}
}

// submitSMSCode submits the bound code and reports whether a session was minted.
func (f *smsPortalFixture) submitSMSCode(challenge *http.Cookie) (*httptest.ResponseRecorder, bool) {
	rec := httptest.NewRecorder()
	f.h.Portal2FASubmit(rec, portalPost("/hpg-portal/2fa", url.Values{"method": {"sms"}, "code": {"654-321"}}, challenge))
	return rec, cookieNamed(rec, portalCookie) != nil
}

// an SMS-only (or email-only) user used to get a portal
// session from the password alone. The session must wait for the second factor.
func TestPortalLoginRequiresSMSFactor(t *testing.T) {
	f := newSMSPortalFixture(t, "sms@example.com")
	h := f.h

	rec := f.login()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/hpg-portal/2fa" {
		t.Fatalf("login: status %d location %q, want 303 to /hpg-portal/2fa", rec.Code, rec.Header().Get("Location"))
	}
	if cookieNamed(rec, portalCookie) != nil {
		t.Fatal("password alone minted a portal session")
	}
	challenge := cookieNamed(rec, portal2FACookie)
	if challenge == nil {
		t.Fatal("no 2FA challenge cookie")
	}

	page := httptest.NewRequest(http.MethodGet, "https://app.example/hpg-portal/2fa", nil)
	page.AddCookie(challenge)
	rec = httptest.NewRecorder()
	h.Portal2FAPage(rec, page)
	if body := rec.Body.String(); !strings.Contains(body, "Send code by SMS") || strings.Contains(body, "Use authenticator app") {
		t.Fatalf("2FA page must offer only the enrolled SMS factor:\n%s", body)
	}

	// A factor the user did not enrol, or an SMS code never sent, must not pass.
	for _, form := range []url.Values{
		{"method": {"totp"}, "code": {"123456"}},
		{"method": {"sms"}, "code": {"123456"}},
	} {
		rec = httptest.NewRecorder()
		h.Portal2FASubmit(rec, portalPost("/hpg-portal/2fa", form, challenge))
		if cookieNamed(rec, portalCookie) != nil {
			t.Fatalf("%v minted a portal session", form)
		}
	}

	// A code sent for this challenge completes it.
	f.bindSMSCode(t, challenge, nil, redis.KeepTTL)
	if rec, ok := f.submitSMSCode(challenge); !ok {
		t.Fatalf("valid SMS code did not mint a session: status %d body %s", rec.Code, rec.Body.String())
	}
}

// A pending MFA challenge carries the epoch of its password proof: a password
// reset or suspension in between must void it, and no session may be stamped
// with an epoch newer than the proof it rests on.
func TestPortalSessionBoundToProofEpoch(t *testing.T) {
	f := newSMSPortalFixture(t, "epoch@example.com")
	ctx := context.Background()

	challenge := f.challenge(t)
	f.bindSMSCode(t, challenge, nil, redis.KeepTTL)
	// Password reset (or suspension) after the password was accepted.
	if _, err := f.db.Exec(`UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?`, f.uid); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.submitSMSCode(challenge); ok {
		t.Fatal("pre-revocation password proof minted a portal session")
	}

	// Direct issuance (password-only and OAuth paths) with a stale proof epoch.
	rec := httptest.NewRecorder()
	if err := f.h.createPortalSession(ctx, rec, f.uid, 0, f.email, "S", false); err != errPortalProofStale {
		t.Fatalf("stale proof: err = %v, want errPortalProofStale", err)
	}
	if cookieNamed(rec, portalCookie) != nil {
		t.Fatal("stale proof set a session cookie")
	}
	rec = httptest.NewRecorder()
	if err := f.h.createPortalSession(ctx, rec, f.uid, 1, f.email, "S", false); err != nil {
		t.Fatalf("current proof: %v", err)
	}
	if cookieNamed(rec, portalCookie) == nil {
		t.Fatal("current proof minted no session")
	}
}

// A challenge record that lost its TTL (recreated by a late write) must still
// expire at its absolute ExpiresAt.
func TestPortal2FAChallengeAbsoluteExpiry(t *testing.T) {
	f := newSMSPortalFixture(t, "expiry@example.com")
	challenge := f.challenge(t)
	f.bindSMSCode(t, challenge, func(st *portal2FAState) {
		st.ExpiresAt = time.Now().Add(-time.Second).Unix()
	}, 0)
	if _, ok := f.submitSMSCode(challenge); ok {
		t.Fatal("expired 2FA challenge minted a portal session")
	}
}
