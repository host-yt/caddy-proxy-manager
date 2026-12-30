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
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/portal"
	"github.com/host-yt/caddy-proxy-manager/internal/oauth2x"
)

func TestPortalOAuthStartRequiresProtectedRoute(t *testing.T) {
	db := portalVerifyDB(t)
	dbf := func() *sql.DB { return db }
	h := &PortalHandlers{DB: dbf, Portal: portal.New(dbf), OAuth2X: &oauth2x.Service{DB: dbf}, Logger: slog.Default()}
	router := chi.NewRouter()
	router.Get("/hpg-portal/oauth/{provider}", h.PortalOAuthStart)
	for _, tc := range []struct {
		back string
		want int
	}{
		{"/", http.StatusNotFound},
		{"/team-a", http.StatusServiceUnavailable}, // Redis is unavailable.
	} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://app.example/hpg-portal/oauth/github?back="+tc.back, nil))
		if rec.Code != tc.want || cookieNamed(rec, portalOAuthStateCookie) != nil {
			t.Errorf("back %q: status %d, want %d without state", tc.back, rec.Code, tc.want)
		}
	}
}

func checkPortalRetryForm(t *testing.T, rec *httptest.ResponseRecorder, back string) {
	t.Helper()
	body := html.UnescapeString(rec.Body.String())
	if cookieNamed(rec, portalCSRFCookie) == nil || !strings.Contains(body, `name="back" value="`+back+`"`) {
		t.Fatalf("missing CSRF cookie or password retry destination %q", back)
	}
	_, link, _ := strings.Cut(body, `href="/hpg-portal/oauth/github?back=`)
	raw, _, _ := strings.Cut(link, `"`)
	if got, err := url.QueryUnescape(raw); err != nil || got != back {
		t.Fatalf("OAuth retry destination = %q, %v, want %q", got, err, back)
	}
}

func TestPortalOAuthDeniedCallbackReturnsToApplication(t *testing.T) {
	db := portalVerifyDB(t)
	dbf := func() *sql.DB { return db }
	h := &PortalHandlers{DB: dbf, Portal: portal.New(dbf), OAuth2X: &oauth2x.Service{DB: dbf}, Secure: true, Logger: slog.Default()}
	if _, err := db.Exec("INSERT INTO oauth_providers (provider, enabled, client_id) VALUES ('github', 1, 'test')"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO users (email, password_hash, role, is_active) VALUES ('denied@example.com', 'x', 'client', 1)"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://panel.example/hpg-portal/oauth/github/callback?back=/public", nil)
	req.Header.Set("X-Forwarded-Host", "other.example")
	payload := portalOAuthStatePayload{Host: "app.example", Back: "/team-a/docs?x=1&y=2", Nonce: "nonce"}
	info := oauth2x.UserInfo{Email: "denied@example.com", EmailVerified: true}
	rec := httptest.NewRecorder()
	h.finishPortalOAuth(req.Context(), rec, req, "github", payload, info)
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusSeeOther || loc.Scheme != "https" || loc.Host != payload.Host ||
		loc.Path != portalLoginPath || loc.Query().Get("back") != payload.Back || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("denied callback: got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	h.LoginPage(rec, httptest.NewRequest(http.MethodGet, loc.String(), nil))
	if !strings.Contains(rec.Body.String(), "not authorized for this application") {
		t.Fatal("login page lost the denial reason")
	}
	checkPortalRetryForm(t, rec, payload.Back)

	// A route removed after OAuth started can no longer vouch for the host.
	if _, err := db.Exec("UPDATE routes SET status = 'disabled' WHERE id = 11"); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.finishPortalOAuth(req.Context(), rec, req, "github", payload, info)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Location") != "" {
		t.Fatalf("unverified destination: got %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestPortalOAuthCancellationConsumesState(t *testing.T) {
	rdb := portalTestRedis(t)
	db := portalVerifyDB(t)
	dbf := func() *sql.DB { return db }
	h := &PortalHandlers{RDB: rdb, Portal: portal.New(dbf), OAuth2X: &oauth2x.Service{DB: dbf}, Secure: true}
	router := chi.NewRouter()
	router.Get("/hpg-portal/oauth/{provider}/callback", h.PortalOAuthCallback)
	state, err := randToken(16)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(portalOAuthStatePayload{Host: "app.example", Back: "/team-a", Nonce: "nonce"})
	if err := rdb.Set(context.Background(), portalOAuthRedisPrefix+state, data, portalOAuthStateTTL).Err(); err != nil {
		t.Fatal(err)
	}
	target := "https://panel.example/hpg-portal/oauth/github/callback?error=access_denied&state=" + url.QueryEscape(state)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://app.example/hpg-portal/login?back=%2Fteam-a&oauth_error=cancelled" {
		t.Fatalf("cancelled: got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	if rec.Code != http.StatusForbidden || rec.Header().Get("Location") != "" {
		t.Fatalf("replayed state: got %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestPortalOAuthHandoffRetryBack(t *testing.T) {
	f := newSMSPortalFixture(t, "retry@example.com")
	f.h.Secure = true
	f.h.OAuth2X = &oauth2x.Service{DB: f.h.DB}
	for _, query := range []string{
		"UPDATE routes SET portal_protect = 0 WHERE id = 10",
		"INSERT INTO route_access_grants (route_id, group_id) VALUES (11, 1)",
		"INSERT INTO oauth_providers (provider, enabled, client_id) VALUES ('github', 1, 'test')",
	} {
		if _, err := f.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "https://panel.example/hpg-portal/oauth/github/callback", nil)
	payload := portalOAuthStatePayload{Host: "app.example", Back: "/team-a/docs?x=1&y=2", Nonce: "nonce"}
	rec := httptest.NewRecorder()
	f.h.finishPortalOAuth(req.Context(), rec, req, "github", payload, oauth2x.UserInfo{Email: f.email, EmailVerified: true})
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusSeeOther || loc.Host != payload.Host || loc.Path != portalOAuthCompletePath ||
		loc.Query().Get("ticket") == "" || loc.Query().Get("back") != payload.Back {
		t.Fatalf("handoff: got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	complete := func(back string) *httptest.ResponseRecorder {
		q := loc.Query()
		q.Set("back", back)
		loc.RawQuery = q.Encode()
		r := httptest.NewRequest(http.MethodGet, loc.String(), nil)
		r.AddCookie(&http.Cookie{Name: portalOAuthStateCookie, Value: payload.Nonce})
		w := httptest.NewRecorder()
		f.h.PortalOAuthComplete(w, r)
		return w
	}
	// While the ticket exists, only its own destination can reach the challenge.
	rec = complete("/team-a/other")
	challenge := cookieNamed(rec, portal2FACookie)
	if challenge == nil || rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/hpg-portal/2fa?back="+url.QueryEscape(payload.Back) {
		t.Fatalf("live ticket: got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	defer f.rdb.Del(context.Background(), portal2FARedisPfx+challenge.Value)

	// A consumed ticket is absent from Redis just like an expired one.
	for _, tc := range []struct{ back, want string }{
		{payload.Back, payload.Back},
		{"/public", "/"},
		{"//other.example/team-a", "/"},
	} {
		rec = complete(tc.back)
		if rec.Code != http.StatusForbidden || cookieNamed(rec, portalCookie) != nil || cookieNamed(rec, portal2FACookie) != nil {
			t.Fatalf("expired handoff: got %d, want denial without session or challenge", rec.Code)
		}
		checkPortalRetryForm(t, rec, tc.want)
	}
}

// the OAuth handoff may only be redeemed on the host that
// started the flow, by the browser holding that flow's nonce.
func TestPortalOAuthCompleteBindsHostAndBrowser(t *testing.T) {
	rdb := portalTestRedis(t)
	db := portalVerifyDB(t)
	res, err := db.Exec(`INSERT INTO users (email, password_hash, role, full_name, is_active)
		VALUES ('o@example.com', 'x', 'client', 'O', 1)`)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	grantPortalHosts(t, db, uid)
	ctx := context.Background()
	epoch, err := auth.UserEpoch(ctx, db, uid)
	if err != nil {
		t.Fatal(err)
	}
	dbf := func() *sql.DB { return db }
	h := &PortalHandlers{
		DB: dbf, RDB: rdb, Portal: portal.New(dbf),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	issue := func(back string) string {
		t.Helper()
		tk, err := randToken(32)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(portalOAuthHandoff{UserID: uid, Epoch: epoch, Email: "o@example.com",
			Back: back, Host: "app.example", Nonce: "browser-nonce", Provider: "github"})
		if err := rdb.Set(ctx, portalOAuthHandoffPrefix+tk, b, portalOAuthHandoffTTL).Err(); err != nil {
			t.Fatal(err)
		}
		return tk
	}
	complete := func(host, ticket, nonce string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "https://"+host+portalOAuthCompletePath+"?ticket="+ticket, nil)
		if nonce != "" {
			r.AddCookie(&http.Cookie{Name: portalOAuthStateCookie, Value: nonce})
		}
		rec := httptest.NewRecorder()
		h.PortalOAuthComplete(rec, r)
		return rec
	}

	cases := []struct {
		name, host, nonce, back string
		ok                      bool
	}{
		{"victim browser without nonce", "app.example", "", "/", false},
		{"other browser's nonce", "app.example", "attacker-nonce", "/", false},
		{"other host", "evil.example", "browser-nonce", "/", false},
		{"protected route without grant", "app.example", "browser-nonce", "/team-a/x", false},
		{"originating browser", "app.example", "browser-nonce", "/", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tk := issue(c.back)
			rec := complete(c.host, tk, c.nonce)
			got := cookieNamed(rec, portalCookie) != nil
			if got != c.ok {
				t.Fatalf("session minted = %v, want %v (status %d)", got, c.ok, rec.Code)
			}
			if c.ok && rec.Header().Get("Location") != c.back {
				t.Fatalf("redirect = %q, want %q", rec.Header().Get("Location"), c.back)
			}
			if c.ok {
				checkPortalSessionHost(t, h, rec)
			}
			// Single use either way.
			if again := complete(c.host, tk, c.nonce); cookieNamed(again, portalCookie) != nil {
				t.Fatal("handoff ticket redeemed twice")
			}
		})
	}

	ticket := issue("/")
	packageExec(t, db, "UPDATE users SET email = 'changed@example.com' WHERE id = ?", uid)
	if rec := complete("app.example", ticket, "browser-nonce"); rec.Code != http.StatusForbidden ||
		cookieNamed(rec, portalCookie) != nil || cookieNamed(rec, portal2FACookie) != nil {
		t.Fatal("handoff survived a change of mailbox")
	}
	packageExec(t, db, "UPDATE users SET email = 'o@example.com', totp_enabled = 1 WHERE id = ?", uid)
	h.Auth = &AuthHandlers{DB: dbf, RDB: rdb, Logger: h.Logger}
	if rec := complete("app.example", issue("/"), "browser-nonce"); rec.Code != http.StatusSeeOther ||
		rec.Header().Get("Location") != "/hpg-portal/2fa" || cookieNamed(rec, portal2FACookie) == nil || cookieNamed(rec, portalCookie) != nil {
		t.Fatalf("expected only a TOTP challenge, status %d", rec.Code)
	}
	packageExec(t, db, "UPDATE users SET totp_enabled = 0 WHERE id = ?", uid)

	for _, tc := range []struct {
		name, change string
	}{
		{"public", "UPDATE routes SET portal_protect = 0 WHERE id = 10"},
		{"unknown", "UPDATE routes SET status = 'disabled' WHERE id = 10"},
		{"ambiguous", "UPDATE routes SET status = 'active', portal_protect = 1, aliases = 'app.example', aliases_verified = 'app.example' WHERE id IN (10, 12)"},
	} {
		ticket := issue("/")
		if _, err := db.Exec(tc.change); err != nil {
			t.Fatal(err)
		}
		rec := complete("app.example", ticket, "browser-nonce")
		if rec.Code != http.StatusForbidden || cookieNamed(rec, portalCookie) != nil {
			t.Errorf("%s route: status %d, want denial without session", tc.name, rec.Code)
		}
	}

	if _, err := db.Exec("UPDATE routes SET aliases = '', aliases_verified = '' WHERE id = 12"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE users SET sms_otp_enabled = 1 WHERE id = ?", uid); err != nil {
		t.Fatal(err)
	}
	h.Auth = &AuthHandlers{DB: dbf, RDB: rdb, Logger: h.Logger}
	rec := complete("app.example", issue("/"), "browser-nonce")
	if cookieNamed(rec, portalCookie) != nil || cookieNamed(rec, portal2FACookie) == nil || rec.Header().Get("Location") != "/hpg-portal/2fa" {
		t.Fatalf("expected a local challenge, status %d", rec.Code)
	}

	if _, err := db.Exec("UPDATE routes SET portal_protect = 0 WHERE id = 10"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO route_access_grants (route_id, group_id) VALUES (11, 1)"); err != nil {
		t.Fatal(err)
	}
	rec = complete("app.example", issue("/team-a"), "browser-nonce")
	location := rec.Header().Get("Location")
	if cookieNamed(rec, portal2FACookie) == nil || location != "/hpg-portal/2fa?back=%2Fteam-a" {
		t.Fatalf("expected a challenge for the protected prefix, got %d %q", rec.Code, location)
	}
	// If the browser loses the challenge before the GET, it can start over.
	rec = httptest.NewRecorder()
	h.Portal2FAPage(rec, httptest.NewRequest(http.MethodGet, "https://app.example"+location, nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != portalLoginURL("/team-a") {
		t.Fatalf("OAuth restart: got %d %q", rec.Code, rec.Header().Get("Location"))
	}
}
