package security

import (
	"net"
	"net/http"
	"testing"
)

func TestIsDangerousProxyBackendCloudMetadata(t *testing.T) {
	for addr, want := range map[string]bool{
		"100.100.100.200":        true,
		"::ffff:100.100.100.200": true,
		"fd00:ec2::254":          true,
		"169.254.169.254":        true,
		"100.100.100.201":        false,
		"fd00:ec2::255":          false,
		"10.0.0.5":               false,
	} {
		if got := IsDangerousProxyBackend(net.ParseIP(addr)); got != want {
			t.Errorf("IsDangerousProxyBackend(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestSafeHTTPClientRefusesHTTPSDowngradeRedirect(t *testing.T) {
	check := SafeHTTPClient(0).CheckRedirect
	req := func(raw string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, tc := range []struct {
		from, to string
		allowed  bool
	}{
		{"https://a.example/", "https://b.example/", true},
		{"http://a.example/", "http://a.example/x", true},
		{"http://a.example/", "https://a.example/", true},
		{"https://a.example/", "http://a.example/", false},
	} {
		err := check(req(tc.to), []*http.Request{req(tc.from)})
		if (err == nil) != tc.allowed {
			t.Errorf("redirect %s -> %s: err=%v, want allowed=%v", tc.from, tc.to, err, tc.allowed)
		}
	}
	// A later hop must not downgrade either.
	if check(req("http://c.example/"), []*http.Request{req("http://a.example/"), req("https://b.example/")}) == nil {
		t.Error("https -> http on a later hop was allowed")
	}
}
