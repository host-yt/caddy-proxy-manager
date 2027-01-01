package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"html"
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

func grantPortalHosts(t *testing.T, db *sql.DB, uid int64) {
	t.Helper()
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (91, 'one@example.com', 'x', 'client'), (92, 'two@example.com', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (1, 91, 'one'), (2, 92, 'two')`,
		`UPDATE routes SET portal_protect = 1 WHERE id = 10`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		   VALUES (2, 2, 'other', '10.0.0.10', 1, 65535, 1, 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, status, domain_verified, portal_protect)
		   VALUES (12, 2, 1, 'other.example', 8080, 'active', 1, 1)`,
		`INSERT INTO access_groups (id, name) VALUES (1, 'both')`,
		`INSERT INTO route_access_grants (route_id, group_id) VALUES (10, 1), (12, 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("INSERT INTO access_group_members (group_id, user_id) VALUES (1, ?)", uid); err != nil {
		t.Fatal(err)
	}
}

func checkPortalSessionHost(t *testing.T, h *PortalHandlers, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cookie := cookieNamed(rec, portalCookie)
	if cookie == nil {
		t.Fatalf("no session, status %d", rec.Code)
	}
	ctx := context.Background()
	t.Cleanup(func() {
		if err := h.RDB.Del(ctx, portalSessPrefix+cookie.Value).Err(); err != nil {
			t.Error(err)
		}
	})
	for _, tc := range []struct {
		host string
		want int
	}{
		{"other.example", http.StatusFound},
		{"APP.example:443", http.StatusOK},
	} {
		r := verifyRequest("/")
		r.Header.Set("X-Forwarded-Host", tc.host)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.Verify(w, r)
		if w.Code != tc.want || (w.Header().Get("X-Forwarded-Email") != "") != (tc.want == http.StatusOK) {
			t.Errorf("verify on %s: got %d, want %d with matching identity headers", tc.host, w.Code, tc.want)
		}
	}
	return cookie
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
	uid, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	grantPortalHosts(t, db, uid)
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
	rec, ok := f.submitSMSCode(challenge)
	if !ok {
		t.Fatalf("valid SMS code did not mint a session: status %d body %s", rec.Code, rec.Body.String())
	}
	checkPortalSessionHost(t, h, rec)
}

func TestPortalPasswordSessionHost(t *testing.T) {
	f := newSMSPortalFixture(t, "host@example.com")
	if _, err := f.db.Exec("UPDATE users SET sms_otp_enabled = 0 WHERE id = ?", f.uid); err != nil {
		t.Fatal(err)
	}
	cookie := checkPortalSessionHost(t, f.h, f.login())

	ctx := context.Background()
	r := verifyRequest("/")
	r.AddCookie(cookie)
	s := f.h.loadPortalSession(ctx, r)
	if s == nil {
		t.Fatal("missing session")
	}
	s.Ver = 1
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.rdb.Set(ctx, portalSessPrefix+cookie.Value, raw, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	if f.h.loadPortalSession(ctx, r) != nil {
		t.Fatal("accepted old session version")
	}
}

func TestPortalChallengeRequiresOriginalHost(t *testing.T) {
	f := newSMSPortalFixture(t, "challenge@example.com")
	challenge := f.challenge(t)
	f.bindSMSCode(t, challenge, nil, redis.KeepTTL)
	r := portalPost("/hpg-portal/2fa", url.Values{"method": {"sms"}, "code": {"654321"}}, challenge)
	r.Host = "other.example"
	rec := httptest.NewRecorder()
	f.h.Portal2FASubmit(rec, r)
	if cookieNamed(rec, portalCookie) != nil {
		t.Fatal("challenge completed on another host")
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
	target := portalGate{Host: "app.example", Back: "/"}
	if err := f.h.createPortalSession(ctx, rec, httptest.NewRequest(http.MethodPost, "/", nil), target, f.uid, 0, f.email, "S", false); err != errPortalProofStale {
		t.Fatalf("stale proof: err = %v, want errPortalProofStale", err)
	}
	if cookieNamed(rec, portalCookie) != nil {
		t.Fatal("stale proof set a session cookie")
	}
	rec = httptest.NewRecorder()
	if err := f.h.createPortalSession(ctx, rec, httptest.NewRequest(http.MethodPost, "/", nil), target, f.uid, 1, f.email, "S", false); err != nil {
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

func TestPortal2FARedirect(t *testing.T) {
	const back = "/team-a/docs?m=email&back=/public"
	for _, tc := range []struct{ back, method, want string }{
		{"/", "", "/hpg-portal/2fa"},
		{"/", "email", "/hpg-portal/2fa?m=email"},
		{back, "sms", "/hpg-portal/2fa?back=" + url.QueryEscape(back) + "&m=sms"},
		{back, "sms&back=/public", "/hpg-portal/2fa?back=" + url.QueryEscape(back)},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/hpg-portal/2fa/send", nil)
		redirectPortal2FA(rec, req, tc.back, "", tc.method)
		if got := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || got != tc.want {
			t.Errorf("method %q, back %q: got %d %q, want 303 %q", tc.method, tc.back, rec.Code, got, tc.want)
		}
	}
}

func TestPortal2FANamedGateRetry(t *testing.T) {
	f := newSMSPortalFixture(t, "switch@example.com")
	packageExec(t, f.db, "UPDATE routes SET portal_protect = 0 WHERE id = 10")
	packageExec(t, f.db, "INSERT INTO route_access_grants (route_id, group_id) VALUES (11, 1)")
	packageExec(t, f.db, "UPDATE users SET totp_enabled = 1, email_otp_enabled = 1 WHERE id = ?", f.uid)
	packageExec(t, f.db, "INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, 'unused')", f.uid)

	// The path resolves to the public root. Only the named gate protects it.
	const back = "/public/100%25?x=1&y=2"
	req := verifyRequest(back)
	rec := httptest.NewRecorder()
	f.h.denyVerify(rec, req, "app.example", 11)
	login, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || login.Query().Get("gate") == "" {
		t.Fatalf("missing gate: %s", rec.Header().Get("Location"))
	}
	gate := login.Query().Get("gate")
	defer f.rdb.Del(t.Context(), portalGatePrefix+gate)
	rec = httptest.NewRecorder()
	f.h.LoginSubmit(rec, portalPost(portalLoginPath, url.Values{
		"email": {f.email}, "password": {portalTestPassword}, "back": {back}, "gate": {gate},
	}))
	challenge := cookieNamed(rec, portal2FACookie)
	if challenge == nil {
		t.Fatalf("missing challenge: %d", rec.Code)
	}
	defer f.rdb.Del(t.Context(), portal2FARedisPfx+challenge.Value)

	// A rejected POST must keep the challenge's destination on the sign-in link.
	bad := portalPost("/hpg-portal/2fa", url.Values{"gate": {"wrong"}}, challenge)
	bad.Header.Del("Cookie")
	bad.AddCookie(challenge)
	rec = httptest.NewRecorder()
	f.h.Portal2FASubmit(rec, bad)
	if rec.Code != http.StatusForbidden || !strings.Contains(html.UnescapeString(rec.Body.String()), "gate="+gate) {
		t.Fatal("CSRF error lost the sign-in ticket")
	}

	var links []string
	for _, current := range []string{"totp", "sms"} {
		page := httptest.NewRequest(http.MethodGet, "https://app.example/hpg-portal/2fa?m="+current, nil)
		page.AddCookie(challenge)
		rec = httptest.NewRecorder()
		f.h.Portal2FAPage(rec, page)
		body := html.UnescapeString(rec.Body.String())
		for _, method := range []string{"totp", "sms", "email", "recovery"} {
			if method == current {
				continue
			}
			prefix := "/hpg-portal/2fa?m=" + method
			_, rest, found := strings.Cut(body, `href="`+prefix)
			if !found {
				t.Fatalf("missing %s link on %s page", method, current)
			}
			suffix, _, _ := strings.Cut(rest, `"`)
			links = append(links, prefix+suffix)
		}
	}
	if err := f.rdb.Del(t.Context(), portal2FARedisPfx+challenge.Value).Err(); err != nil {
		t.Fatal(err)
	}
	for _, link := range links {
		page := httptest.NewRequest(http.MethodGet, "https://app.example"+link, nil)
		page.AddCookie(challenge)
		rec = httptest.NewRecorder()
		f.h.Portal2FAPage(rec, page)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != login.String() {
			t.Errorf("expired switch %q: got %d %q", link, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func TestPortal2FAMissingChallengeBack(t *testing.T) {
	db := portalVerifyDB(t)
	h := &PortalHandlers{Portal: portal.New(func() *sql.DB { return db })}
	for _, tc := range []struct{ back, want string }{
		{"/team-a/docs?x=1&y=2", "/team-a/docs?x=1&y=2"},
		{"/team-a?next=//other.example&back=/public", "/team-a?next=//other.example&back=/public"},
		{"/public", "/"},
		{"//other.example/team-a", "/"},
		{"/%2Fother.example/team-a", "/"},
	} {
		want := portalLoginPath + "?back=" + url.QueryEscape(tc.want)
		page := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://app.example/hpg-portal/2fa?back="+url.QueryEscape(tc.back), nil)
		h.Portal2FAPage(page, req)
		if got := page.Header().Get("Location"); page.Code != http.StatusSeeOther || got != want {
			t.Errorf("GET /hpg-portal/2fa back %q: got %d %q, want 303 %q", tc.back, page.Code, got, want)
		}

		for _, path := range []string{"/hpg-portal/2fa", "/hpg-portal/2fa/send"} {
			rec := httptest.NewRecorder()
			req := portalPost(path, url.Values{"back": {tc.back}})
			if path == "/hpg-portal/2fa/send" {
				h.Portal2FASend(rec, req)
			} else {
				h.Portal2FASubmit(rec, req)
			}
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
				t.Errorf("%s back %q: got %d %q", path, tc.back, rec.Code, rec.Header().Get("Location"))
			}
		}
	}
}

func TestPortal2FARestartAndLogoutProtectedPrefix(t *testing.T) {
	f := newSMSPortalFixture(t, "prefix@example.com")
	if _, err := f.db.Exec("UPDATE routes SET portal_protect = 0 WHERE id = 10"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec("INSERT INTO route_access_grants (route_id, group_id) VALUES (11, 1)"); err != nil {
		t.Fatal(err)
	}
	const back = "/team-a/docs?x=1&y=2"
	// A stale cookie also reaches the retry redirect after the Redis lookup.
	stale := &http.Cookie{Name: portal2FACookie, Value: "missing-challenge"}
	retry := httptest.NewRecorder()
	f.h.Portal2FASubmit(retry, portalPost("/hpg-portal/2fa", url.Values{"back": {back}}, stale))
	if retry.Code != http.StatusSeeOther || retry.Header().Get("Location") != portalLoginPath+"?back="+url.QueryEscape(back) {
		t.Fatalf("missing challenge: got %d %q", retry.Code, retry.Header().Get("Location"))
	}

	login := func() *http.Cookie {
		t.Helper()
		rec := httptest.NewRecorder()
		f.h.LoginSubmit(rec, portalPost(portalLoginPath, url.Values{
			"email": {f.email}, "password": {portalTestPassword}, "back": {back},
		}))
		challenge := cookieNamed(rec, portal2FACookie)
		if challenge == nil || rec.Header().Get("Location") != "/hpg-portal/2fa?back="+url.QueryEscape(back) {
			t.Fatalf("login: got %d %q", rec.Code, rec.Header().Get("Location"))
		}
		return challenge
	}
	challenge := login()
	page := httptest.NewRequest(http.MethodGet, "https://app.example/hpg-portal/2fa?back=/public", nil)
	page.AddCookie(challenge)
	rec := httptest.NewRecorder()
	f.h.Portal2FAPage(rec, page)
	body := html.UnescapeString(rec.Body.String())
	if strings.Count(body, `name="back" value="`+back+`"`) != 2 {
		t.Fatal("send and verify forms must both preserve the challenge destination")
	}
	_, link, _ := strings.Cut(body, `href="/hpg-portal/login?back=`)
	rawBack, _, _ := strings.Cut(link, `"`)
	if got, err := url.QueryUnescape(rawBack); err != nil || got != back {
		t.Fatalf("back to sign in: got %q, %v", got, err)
	}

	f.bindSMSCode(t, challenge, func(st *portal2FAState) {
		st.ExpiresAt = time.Now().Add(-time.Second).Unix()
	}, time.Minute)
	rec, ok := f.submitSMSCode(challenge)
	if ok || rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != portalLoginURL(back) {
		t.Fatalf("expired challenge: got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	challenge = login()
	f.bindSMSCode(t, challenge, nil, redis.KeepTTL)
	rec, ok = f.submitSMSCode(challenge)
	if !ok || rec.Header().Get("Location") != back {
		t.Fatalf("retry: got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	session := cookieNamed(rec, portalCookie)
	rec = httptest.NewRecorder()
	f.h.Logout(rec, portalPost("/hpg-portal/logout", url.Values{}, session))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != portalLoginURL("/team-a/docs") {
		t.Fatalf("logout: got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if n, err := f.rdb.Exists(context.Background(), portalSessPrefix+session.Value).Result(); err != nil || n != 0 {
		t.Fatalf("logout: session exists = %d, err = %v", n, err)
	}
}

func TestPortalLoginPolishCredentialError(t *testing.T) {
	f := newSMSPortalFixture(t, "polish-login@example.com")
	for _, email := range []string{f.email, "unknown@example.com"} {
		r := portalPost("/hpg-portal/login", url.Values{"email": {email}, "password": {"wrong"}})
		r.Header.Set("Accept-Language", "pl-PL")
		w := httptest.NewRecorder()
		f.h.LoginSubmit(w, r)
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "Nieprawidłowy email lub hasło.") {
			t.Errorf("login for %s returned %d without the expected Polish error", email, w.Code)
		}
	}
}
