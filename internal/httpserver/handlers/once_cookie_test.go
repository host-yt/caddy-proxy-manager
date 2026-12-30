package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

func TestOnceCookieShownOnceAndNotInURL(t *testing.T) {
	post := httptest.NewRecorder()
	setOnceCookie(post, httptest.NewRequest("POST", "/admin/tunnels", nil), nil, "hpg_new_tunnel", "/admin/tunnels", "tok123")
	set := post.Result().Cookies()
	if len(set) != 1 || !set[0].HttpOnly || set[0].SameSite != http.SameSiteStrictMode || set[0].MaxAge <= 0 {
		t.Fatalf("bad cookie: %+v", set)
	}

	get := httptest.NewRequest("GET", "/admin/tunnels", nil)
	get.AddCookie(set[0])
	rec := httptest.NewRecorder()
	if v := takeOnceCookie(rec, get, nil, "hpg_new_tunnel", "/admin/tunnels"); v != "tok123" {
		t.Fatalf("got %q", v)
	}
	cleared := rec.Result().Cookies()
	if len(cleared) != 1 || cleared[0].MaxAge >= 0 {
		t.Fatalf("cookie not cleared: %+v", cleared)
	}
	if v := takeOnceCookie(httptest.NewRecorder(), httptest.NewRequest("GET", "/admin/tunnels", nil), nil, "hpg_new_tunnel", "/admin/tunnels"); v != "" {
		t.Fatalf("value without cookie: %q", v)
	}
}

func TestPortalPasswordContinueKeepsTicketInCookie(t *testing.T) {
	h := &AuthHandlers{Sessions: auth.NewSessionManager(nil, "session", true, "strict", time.Hour)}
	req := httptest.NewRequest(http.MethodGet, "https://panel.example.test/auth/oidc/callback", nil)
	rec := httptest.NewRecorder()
	const ticket = "continuation-ticket"
	h.renderPortalPasswordContinue(rec, req, ticket)

	const continuePath = "/auth/oidc/portal-password"
	c := cookieNamed(rec, "hpg_portal_password")
	if c == nil || c.Value != ticket || c.Path != continuePath || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("expected a strict, secure ticket cookie scoped to the continuation path")
	}
	if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("expected a non-cacheable continuation page without an HTTP redirect or referrer")
	}
	body := rec.Body.String()
	if strings.Contains(body, ticket) || !strings.Contains(body, `content="0;url=`+continuePath+`"`) ||
		!strings.Contains(body, `href="`+continuePath+`"`) {
		t.Fatal("refresh and fallback link must use the continuation path without exposing the ticket")
	}
}
