package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/captcha"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func registerFrom(h *AuthHandlers, email, addr string) *httptest.ResponseRecorder {
	r := portalPost("/auth/register", url.Values{"email": {email}})
	r.RemoteAddr = addr
	rec := httptest.NewRecorder()
	h.RegisterSubmit(rec, r)
	return rec
}

func TestRegisterLimitSharedAcrossReplicas(t *testing.T) {
	rdb := portalTestRedis(t)
	first, db := registerTestHandlers(t, "register-limit.db")
	packageExec(t, db, store.UpsertSettingSQL(), "auth.allow_self_registration", "1", 0)
	first.RDB = rdb
	second := *first
	keys := []string{registerRateKey("192.0.2.77"), registerRateKey("2001:db8:77::1")}
	rdb.Del(t.Context(), keys...)
	defer rdb.Del(t.Context(), keys...)

	if rec := registerFrom(first, "one@example.test", "192.0.2.77:1"); rec.Code != http.StatusSeeOther {
		t.Fatalf("first: %d", rec.Code)
	}
	rec := registerFrom(&second, "two@example.test", "192.0.2.77:2")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "60" ||
		!strings.Contains(rec.Body.String(), "Too many registration attempts") {
		t.Fatalf("second replica: %d %s", rec.Code, rec.Body.String())
	}
	if ttl := rdb.TTL(t.Context(), keys[0]).Val(); ttl <= 0 || ttl > registerRateWindow {
		t.Fatalf("limit key TTL %v", ttl)
	}
	if rec := registerFrom(first, "three@example.test", "[2001:db8:77::1]:1"); rec.Code != http.StatusSeeOther {
		t.Fatalf("IPv6: %d", rec.Code)
	}
	if rec := registerFrom(first, "four@example.test", "[2001:db8:77::2]:1"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("same /64: %d", rec.Code)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users") != 2 {
		t.Fatal("a limited attempt created an account")
	}
}

func TestRegisterRefusedWhenLimiterDown(t *testing.T) {
	h, db := registerTestHandlers(t, "register-down.db")
	packageExec(t, db, store.UpsertSettingSQL(), "auth.allow_self_registration", "1", 0)
	h.RDB = redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: 200 * time.Millisecond})
	defer h.RDB.Close()
	if rec := registerFrom(h, "one@example.test", "192.0.2.78:1"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d", rec.Code)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users") != 0 {
		t.Fatal("account created without a limit check")
	}
}

func TestRegisterRequiresCaptcha(t *testing.T) {
	h, db := registerTestHandlers(t, "register-captcha.db")
	packageExec(t, db, store.UpsertSettingSQL(), "auth.allow_self_registration", "1", 0)
	page := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		middleware.SecurityHeaders(http.HandlerFunc(h.RegisterPage)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/register", nil))
		return rec
	}
	if strings.Contains(page().Body.String(), "data-sitekey") {
		t.Fatal("CAPTCHA shown while disabled")
	}
	h.Captcha = captcha.New("turnstile", "test")
	h.Captcha.SetSiteKey("public-test")
	rec := page()
	if !strings.Contains(rec.Body.String(), `data-sitekey="public-test"`) || !strings.Contains(rec.Body.String(), "turnstile/v0/api.js") {
		t.Fatalf("no CAPTCHA on the form: %s", rec.Body.String())
	}
	// The rendered page must work under the policy sent with it.
	nonce := regexp.MustCompile(`'nonce-([^']+)'`).FindStringSubmatch(rec.Header().Get("Content-Security-Policy"))
	if nonce == nil {
		t.Fatal("no nonce in the policy")
	}
	for _, tag := range regexp.MustCompile(`<script[^>]*>`).FindAllString(rec.Body.String(), -1) {
		// html/template escapes "+" in attributes.
		if !strings.Contains(strings.ReplaceAll(tag, "&#43;", "+"), `nonce="`+nonce[1]+`"`) {
			t.Errorf("script without the response nonce: %s", tag)
		}
	}
	failed := registerFrom(h, "bot@example.test", "192.0.2.79:1")
	if failed.Code != http.StatusBadRequest || !strings.Contains(failed.Body.String(), "Captcha verification failed.") ||
		!strings.Contains(failed.Body.String(), `value="bot@example.test"`) {
		t.Fatalf("missing CAPTCHA: %d %s", failed.Code, failed.Body.String())
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users") != 0 {
		t.Fatal("account created without CAPTCHA")
	}
}

// A failed CAPTCHA must not use up the visitor's one attempt per minute.
func TestRegisterCaptchaBeforeLimit(t *testing.T) {
	rdb := portalTestRedis(t)
	h, db := registerTestHandlers(t, "register-captcha-limit.db")
	packageExec(t, db, store.UpsertSettingSQL(), "auth.allow_self_registration", "1", 0)
	h.RDB = rdb
	key := registerRateKey("192.0.2.80")
	rdb.Del(t.Context(), key)
	defer rdb.Del(t.Context(), key)
	h.Captcha = captcha.New("turnstile", "test")
	if rec := registerFrom(h, "a@example.test", "192.0.2.80:1"); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing CAPTCHA: %d", rec.Code)
	}
	h.Captcha = nil
	if rec := registerFrom(h, "a@example.test", "192.0.2.80:1"); rec.Code != http.StatusSeeOther {
		t.Fatalf("retry: %d", rec.Code)
	}
}
