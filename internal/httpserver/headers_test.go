package httpserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestSecurityHeadersCachePolicy(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, tc := range []struct {
		handler http.Handler
		want    string
	}{
		{ok, "no-store"},
		{staticCacheHeaders(ok), "public, max-age=3600"},
	} {
		w := httptest.NewRecorder()
		middleware.SecurityHeaders(tc.handler).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if got := w.Result().Header.Get("Cache-Control"); got != tc.want {
			t.Errorf("Cache-Control = %q, want %q", got, tc.want)
		}
	}
}

// The middleware must sit in front of every route, error pages included.
func TestServerSendsSecurityHeaders(t *testing.T) {
	s, _ := portalIPServer(t, nil)
	for _, path := range []string{"/healthz", "/auth/login", "/admin", "/no-such-page"} {
		r := httptest.NewRequest(http.MethodHead, path, nil)
		r.RemoteAddr = "172.18.0.5:1"
		r.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		h := w.Result().Header
		if csp := h.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "'nonce-") {
			t.Errorf("%s (%d): CSP %q", path, w.Code, csp)
		}
		if h.Get("Strict-Transport-Security") == "" {
			t.Errorf("%s (%d): no HSTS", path, w.Code)
		}
	}
}
