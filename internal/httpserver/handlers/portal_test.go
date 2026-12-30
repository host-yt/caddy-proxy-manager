package handlers

import (
	"encoding/json"
	"net/http"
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
		})
	}
}

// The OAuth flow validates the same value three times (start, callback,
// completion), each pass decoding once more. No pass may emit a path a browser
// turns into a cross-origin reference.
func TestPortalSafeBackRepeatedValidation(t *testing.T) {
	for _, in := range []string{"/%252509/evil.com", "/%2509/evil.com", "/%25252F/evil.com"} {
		back := in
		for i := 0; i < 3; i++ {
			back = portalSafeBack(back, "app.example.com")
			if strings.ContainsAny(back, "\t\r\n") || strings.HasPrefix(back, "//") {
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
