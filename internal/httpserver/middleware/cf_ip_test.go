package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// CF-Connecting-IP replaces RemoteAddr only for a Cloudflare peer, and only
// when it carries a single valid address.
func TestCloudflareIP(t *testing.T) {
	const cfPeer = "173.245.48.1:443"
	for _, tc := range []struct {
		name, peer, header, want string
	}{
		{"edge peer", cfPeer, "203.0.113.7", "203.0.113.7"},
		{"direct peer", "198.51.100.9:5000", "203.0.113.7", "198.51.100.9:5000"},
		{"garbage", cfPeer, "not-an-ip", cfPeer},
		{"list", cfPeer, "203.0.113.7, 10.0.0.1", cfPeer},
	} {
		var got string
		h := CloudflareIP(func() bool { return true })(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got = r.RemoteAddr
		}))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tc.peer
		req.Header.Set("CF-Connecting-IP", tc.header)
		h.ServeHTTP(httptest.NewRecorder(), req)
		if got != tc.want {
			t.Errorf("%s: RemoteAddr = %q, want %q", tc.name, got, tc.want)
		}
	}
}
