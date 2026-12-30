package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func trustedPeerReq(headers map[string]string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "172.18.0.5:12345" // inside the trusted docker bridge
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func finalRemoteAddr(t *testing.T, mwFn func(http.Handler) http.Handler, r *http.Request) string {
	t.Helper()
	var got string
	h := mwFn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.RemoteAddr
	}))
	h.ServeHTTP(httptest.NewRecorder(), r)
	return got
}

// TestTrustedRealIP_IgnoresClientHeadersByDefault is the regression for
// HPG-SEC-005: from a trusted peer, an attacker-controlled True-Client-IP or
// X-Real-IP must not override RemoteAddr unless the operator explicitly
// opted that exact header in.
func TestTrustedRealIP_IgnoresClientHeadersByDefault(t *testing.T) {
	cidrs := ParseCIDRList([]string{"172.18.0.0/16"})
	mwFn := TrustedRealIP(cidrs, nil)

	r := trustedPeerReq(map[string]string{
		"True-Client-IP": "9.9.9.9",
		"X-Real-IP":      "8.8.8.8",
	})
	got := finalRemoteAddr(t, mwFn, r)
	if got == "9.9.9.9" || got == "8.8.8.8" {
		t.Fatalf("RemoteAddr = %q, must not trust client-set True-Client-IP/X-Real-IP by default", got)
	}
}

func TestPanelHTTPS(t *testing.T) {
	h := PanelHTTPS(ParseCIDRList([]string{"172.18.0.0/16"}))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		target, proto string
		trusted       bool
		want          int
	}{
		{"https://panel.example/auth/login", "", false, 204},
		{"/auth/2fa", "https", true, 204},
		{"/auth/2fa", "https", false, 403},
		{"/auth/login", "", true, 403},
		{"/admin", "http", true, 403},
		{"/app/account", "", false, 403},
		{"/install/", "", false, 204},
		{"/readyz", "", false, 204},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.target, nil)
		if tc.trusted {
			r.RemoteAddr = "172.18.0.5:12345"
		}
		if tc.proto != "" {
			r.Header.Set("X-Forwarded-Proto", tc.proto)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.want {
			t.Errorf("%+v: got %d", tc, rec.Code)
		}
	}
}

// TestTrustedRealIP_PrefersVerifiedXFFEntry: the right-hand non-trusted XFF
// hop wins even when a spoofable header is also present.
func TestTrustedRealIP_PrefersVerifiedXFFEntry(t *testing.T) {
	cidrs := ParseCIDRList([]string{"172.18.0.0/16"})
	mwFn := TrustedRealIP(cidrs, nil)

	r := trustedPeerReq(map[string]string{
		"X-Forwarded-For": "203.0.113.7, 172.18.0.9",
		"True-Client-IP":  "9.9.9.9", // attacker-set, must lose
	})
	got := finalRemoteAddr(t, mwFn, r)
	if got != "203.0.113.7" {
		t.Fatalf("RemoteAddr = %q, want the verified XFF entry 203.0.113.7", got)
	}
}

func TestTrustedRealIPForwardedChain(t *testing.T) {
	mwFn := TrustedRealIP(ParseCIDRList([]string{"172.18.0.0/16"}), ParseTrustHeaders([]string{"X-Real-IP"}))
	const peer = "172.18.0.5:12345"
	for _, tc := range []struct {
		lines []string
		want  string
	}{
		{[]string{"198.51.100.66", "203.0.113.7"}, "203.0.113.7"},
		{[]string{"198.51.100.66, 203.0.113.7:51234"}, "203.0.113.7"},
		{[]string{"198.51.100.66", "[2001:db8::1]:443, 172.18.0.9:80"}, "2001:db8::1"},
		{[]string{"198.51.100.66, unknown"}, peer},
		{[]string{"172.18.0.9"}, "198.51.100.11"},
		{[]string{"198.51.100.66", "", "172.18.0.9"}, peer},
		{[]string{"198.51.100.66, 203.0.113.7:65536"}, peer},
	} {
		r := trustedPeerReq(map[string]string{"X-Real-IP": "198.51.100.11"})
		for _, line := range tc.lines {
			r.Header.Add("X-Forwarded-For", line)
		}
		if got := finalRemoteAddr(t, mwFn, r); got != tc.want {
			t.Errorf("XFF %q: got %q, want %q", tc.lines, got, tc.want)
		}
	}
	relay := TrustedRealIPWithPortal(ParseCIDRList([]string{"172.18.0.0/16"}), ParseTrustHeaders([]string{"X-Real-IP"}),
		func(*http.Request, string) bool { return true })
	r := httptest.NewRequest(http.MethodGet, "/hpg-portal/login", nil)
	r.RemoteAddr = "10.9.0.2:4000"
	r.Header.Set("X-Forwarded-For", "172.18.0.9")
	r.Header.Set("X-Real-IP", "198.51.100.11")
	if got := finalRemoteAddr(t, relay, r); got != "10.9.0.2:4000" {
		t.Errorf("relay must not gain the header opt-in: got %q", got)
	}
}

// TestTrustedRealIP_HonorsExplicitlyTrustedHeader: an operator who names
// X-Real-IP (their edge appliance overwrites it) gets it honored - but only
// that header, not True-Client-IP, which stays untrusted.
func TestTrustedRealIP_HonorsExplicitlyTrustedHeader(t *testing.T) {
	cidrs := ParseCIDRList([]string{"172.18.0.0/16"})
	mwFn := TrustedRealIP(cidrs, ParseTrustHeaders([]string{"X-Real-IP"}))

	r := trustedPeerReq(map[string]string{"X-Real-IP": "198.51.100.4"})
	if got := finalRemoteAddr(t, mwFn, r); got != "198.51.100.4" {
		t.Fatalf("RemoteAddr = %q, want the explicitly trusted X-Real-IP", got)
	}

	r2 := trustedPeerReq(map[string]string{"True-Client-IP": "198.51.100.4"})
	if got := finalRemoteAddr(t, mwFn, r2); got == "198.51.100.4" {
		t.Fatalf("RemoteAddr = %q, True-Client-IP must stay untrusted (only X-Real-IP was opted in)", got)
	}
}

// TestTrustedRealIP_UntrustedPeerIgnoresEverything: a peer outside the
// trusted CIDRs never gets any header honored, regardless of opt-in.
func TestTrustedRealIP_UntrustedPeerIgnoresEverything(t *testing.T) {
	cidrs := ParseCIDRList([]string{"172.18.0.0/16"})
	mwFn := TrustedRealIP(cidrs, ParseTrustHeaders([]string{"True-Client-IP", "X-Real-IP"}))

	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.50:1234" // outside the trusted range
	r.Header.Set("True-Client-IP", "9.9.9.9")
	got := finalRemoteAddr(t, mwFn, r)
	if got != "203.0.113.50:1234" {
		t.Fatalf("RemoteAddr = %q, untrusted peer must keep its own address", got)
	}
}

// TestIPAllowList_MalformedFailsClosed is the regression for #54: a
// configured but unparseable allowlist must deny, not fall open.
func TestIPAllowList_MalformedFailsClosed(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	status := func(allow []string, remote string) int {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		rec := httptest.NewRecorder()
		IPAllowList(ParseCIDRList(allow), ok).ServeHTTP(rec, r)
		return rec.Code
	}
	if got := status([]string{"10.0.0.0/33", "not-an-ip"}, "203.0.113.9:1"); got != http.StatusNotFound {
		t.Fatalf("all-invalid list: got %d, want 404", got)
	}
	if got := status([]string{"bogus", "10.0.0.5"}, "203.0.113.9:1"); got != http.StatusNotFound {
		t.Fatalf("partly-invalid list, outsider: got %d, want 404", got)
	}
	if got := status([]string{"bogus", "10.0.0.5"}, "10.0.0.5:1"); got != http.StatusOK {
		t.Fatalf("partly-invalid list, valid entry: got %d, want 200", got)
	}
	if got := status([]string{" ", ""}, "203.0.113.9:1"); got != http.StatusOK {
		t.Fatalf("empty setting must stay open: got %d, want 200", got)
	}
}
