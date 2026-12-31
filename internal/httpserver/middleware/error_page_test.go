package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

func TestErrorPage(t *testing.T) {
	forbidden := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "super_admin role required <b>", http.StatusForbidden)
	})
	call := func(h http.Handler, accept, referer string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://panel.test/admin/settings/smtp", nil)
		r.Header.Set("Accept", accept)
		r.Header.Set("Referer", referer)
		r = r.WithContext(ContextWithSession(r.Context(), &auth.Session{UserID: 1, Role: "support"}))
		rec := httptest.NewRecorder()
		ErrorPage(h).ServeHTTP(rec, r)
		return rec
	}

	rec := call(forbidden, "text/html,*/*", "http://panel.test/admin/settings?tab=smtp")
	body := rec.Body.String()
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("got %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	for _, want := range []string{`href="/admin/settings?tab=smtp"`, `href="/admin/map"`, "super_admin role required &lt;b&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if body := call(forbidden, "text/html", "http://other.test/evil").Body.String(); strings.Contains(body, "evil") {
		t.Error("links to another site")
	}
	if rec := call(forbidden, "*/*", ""); rec.Body.String() != "super_admin role required <b>\n" {
		t.Errorf("script response changed: %q", rec.Body.String())
	}

	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("fine"))
		w.(http.Flusher).Flush()
	})
	if rec := call(ok, "text/html", ""); rec.Code != http.StatusOK || rec.Body.String() != "fine" || !rec.Flushed {
		t.Errorf("success changed: %d %q flushed=%v", rec.Code, rec.Body.String(), rec.Flushed)
	}
}
