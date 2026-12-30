package httpserver

import (
	"net/http"
	"net/http/httptest"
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
