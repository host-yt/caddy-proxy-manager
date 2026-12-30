package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// portalSafeBack is the load-bearing open-redirect guard for the login
// handshake. Anything that isn't a same-origin absolute path must collapse to
// "/" so a crafted ?back= can't bounce the user to an attacker origin.
func TestPortalSafeBack(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", "/"},
		{"simple path", "/dashboard", "/dashboard"},
		{"path with query", "/app?tab=2", "/app?tab=2"},
		{"absolute http", "http://evil.com/x", "/"},
		{"absolute https", "https://evil.com/x", "/"},
		{"protocol relative", "//evil.com/x", "/"},
		{"backslash trick", "/\\evil.com", "/"},
		{"scheme relative with backslash", "\\/evil.com", "/"},
		{"host only", "evil.com/x", "/"},
		{"javascript scheme", "javascript:alert(1)", "/"},
		{"relative no slash", "foo/bar", "/"},
		{"escaped leading slash", "%2Fdashboard", "/"},
		{"root", "/", "/"},
		{"deep path", "/a/b/c?x=1&y=2", "/a/b/c?x=1&y=2"},
		// url.Parse decodes these into "//evil.com" and "/\\evil.com".
		{"encoded slash", "/%2F/evil.com", "/"},
		{"encoded slashes lowercase", "/%2f%2fevil.com/x", "/"},
		{"encoded backslash", "/%5Cevil.com", "/"},
		{"encoded tab", "/%09/evil.com", "/"},
		{"encoded newline", "/a%0A/b", "/"},
		{"encoded DEL", "/a%7F", "/"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := portalSafeBack(c.in, "app.example.com")
			if got != c.want {
				t.Errorf("portalSafeBack(%q) = %q, want %q", c.in, got, c.want)
			}
			w := httptest.NewRecorder()
			redirectWithFlash(w, httptest.NewRequest(http.MethodPost, "/", nil), c.in, "a & b", "")
			want := c.want
			if want == "/" && c.in != "/" {
				want = "/admin"
			}
			sep := "?"
			if strings.Contains(want, "?") {
				sep = "&"
			}
			if loc := w.Header().Get("Location"); loc != want+sep+"flash=a+%26+b" {
				t.Errorf("unexpected flash redirect %q", loc)
			}
		})
	}
}

// OAuth start, callback and completion must validate the same escaped target.
func TestPortalSafeBackRepeatedValidation(t *testing.T) {
	for _, in := range []string{
		"/%252509/evil.com", "/%2509/evil.com", "/%25252F/evil.com",
		"/public/100%25", "/public/a%3Fb%23c%2Fd?next=%2Fdocs", "/public/%2525",
	} {
		back := in
		for i := 0; i < 3; i++ {
			back = portalSafeBack(back, "app.example.com")
			if back != in {
				t.Fatalf("%q after pass %d = %q", in, i+1, back)
			}
		}
	}
}

func TestPortalSafeBackTooLong(t *testing.T) {
	const prefix = "/team-a/docs?q="
	limit := prefix + strings.Repeat("x", portalMaxBackLen-len(prefix))
	long := strings.Repeat("x", portalMaxBackLen)
	for _, tc := range []struct{ raw, want string }{
		{limit, limit},
		{limit + "x", "/team-a/docs"},
		{"/" + long, "/"},
		{"/" + long + "?q=1", "/"},
		{"//other.example/?q=" + long, "/"},
		{"/%2Fother.example/?q=" + long, "/"},
		{"/%5Cother.example/?q=" + long, "/"},
		{"/%09/other.example/?q=" + long, "/"},
	} {
		if got := portalSafeBack(tc.raw, "h"); got != tc.want {
			t.Errorf("back beginning %.24q: got %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestRestartPortalVerificationStaysOnOrigin(t *testing.T) {
	const local = "/public/a%3Fb%2Fc?next=%2Fdocs&tab=2"
	const repeated = "/public//reports/%2F?tab=2&tab=1"
	const rootQuery = "/?next=https%3A%2F%2Fother.example&next=%2Fdocs"
	for _, tc := range []struct{ back, want string }{
		{local, local},
		{local + "#fragment", local},
		{repeated, repeated},
		{rootQuery, rootQuery},
		{"/public/100%25?", "/public/100%25"},
		{"https://other.example/app", "/"},
		{"//other.example/app", "/"},
		{"///other.example/app", "/"},
		{"/%2Fother.example/app", "/"},
		{"/%5Cother.example/app", "/"},
		{"/%09/other.example/app", "/"},
		{"/app?x=1\r\nLocation: //other.example", "/"},
		{"/bad%ZZ", "/"},
	} {
		req := httptest.NewRequest(http.MethodPost, "https://app.example/hpg-portal/login", nil)
		req.Header.Set("X-Forwarded-Host", "other.example")
		rec := httptest.NewRecorder()
		restartPortalVerification(rec, req, tc.back)
		if got := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || got != tc.want {
			t.Errorf("back %q: got %d %q, want 303 %q", tc.back, rec.Code, got, tc.want)
		}
	}
}

func TestPortal2FAStateRoundTrip(t *testing.T) {
	st := portal2FAState{
		UserID: 42, Email: "u@example.com", Username: "Alice",
		Back: "/dash", Host: "app.example.com", RememberMe: true,
		Attempts: 2, ExpiresAt: 1800000000,
	}
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var st2 portal2FAState
	if err := json.Unmarshal(b, &st2); err != nil {
		t.Fatal(err)
	}
	if st2.Attempts != 2 || st2.ExpiresAt != 1800000000 {
		t.Errorf("round-trip lost fields: %+v", st2)
	}
	// Zero Attempts must be omitted (omitempty) so old states still unmarshal cleanly.
	st3 := portal2FAState{UserID: 1, ExpiresAt: 1800000000}
	b2, _ := json.Marshal(st3)
	if strings.Contains(string(b2), `"a":`) {
		t.Errorf("zero Attempts should be omitted from JSON: %s", b2)
	}
	if portal2FAMaxAttempts != 3 {
		t.Errorf("portal2FAMaxAttempts = %d, want 3", portal2FAMaxAttempts)
	}
}

func TestParseSameSite(t *testing.T) {
	if ParseSameSite("strict") != http.SameSiteStrictMode {
		t.Error("strict should map to SameSiteStrictMode")
	}
	if ParseSameSite("none") != http.SameSiteNoneMode {
		t.Error("none should map to SameSiteNoneMode")
	}
	// Default (unknown) must be Lax to match the panel session cookie.
	if ParseSameSite("bogus") != http.SameSiteLaxMode {
		t.Error("unknown SameSite should default to Lax")
	}
}
