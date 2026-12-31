package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

func TestBlockImpersonatedWrites(t *testing.T) {
	h := BlockImpersonatedWrites(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for _, c := range []struct {
		method string
		by     int64
		want   int
	}{{"POST", 0, 200}, {"POST", 7, 403}, {"DELETE", 7, 403}, {"GET", 7, 200}} {
		r := httptest.NewRequest(c.method, "/app/api-keys", nil)
		r = r.WithContext(ContextWithSession(r.Context(), &auth.Session{ImpersonatorUserID: c.by}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s impersonator=%d: got %d want %d", c.method, c.by, w.Code, c.want)
		}
	}
}
