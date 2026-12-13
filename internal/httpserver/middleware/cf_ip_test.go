package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/cloudflare"
)

func TestCloudflareIPOriginAuthentication(t *testing.T) {
	const edge = "173.245.48.1"
	const proxy = "172.18.0.5:1234"
	const client = "203.0.113.5"
	secret := strings.Repeat("a", 64)
	ok := []string{secret}
	cases := []struct {
		name, peer, forwarded, configured, want string
		credentials, ips                        []string
		enabled                                 bool
	}{
		{"direct authenticated", edge + ":1234", "", secret, client, ok, []string{client}, true},
		{"controlled proxy authenticated", proxy, "192.0.2.5, " + edge, secret, client, ok, []string{client}, true},
		{"controlled proxy without credential", proxy, "192.0.2.5, " + edge, secret, edge, nil, []string{client}, true},
		{"direct without credential", edge, "", secret, edge, nil, []string{client}, true},
		{"wrong credential", edge, "", secret, edge, []string{strings.Repeat("b", 64)}, []string{client}, true},
		{"duplicate credentials", edge, "", secret, edge, []string{secret, secret}, []string{client}, true},
		{"no configured secret", edge, "", "", edge, []string{""}, []string{client}, true},
		{"short configured secret", edge, "", "short", edge, []string{"short"}, []string{client}, true},
		{"disabled", edge, "", secret, edge, ok, []string{client}, false},
		{"non Cloudflare peer", "192.0.2.20", edge, secret, "192.0.2.20", ok, []string{client}, true},
		{"malformed address", edge, "", secret, edge, ok, []string{client + ":1234"}, true},
		{"duplicate addresses", edge, "", secret, edge, ok, []string{client, "192.0.2.10"}, true},
		{"IPv6 address", edge, "", secret, "2001:db8::1", ok, []string{"2001:0db8::1"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			req.RemoteAddr = tc.peer
			req.Header.Set("X-Forwarded-For", tc.forwarded)
			for _, credential := range tc.credentials {
				req.Header.Add(cloudflare.OriginAuthHeader, credential)
			}
			for _, ip := range tc.ips {
				req.Header.Add("CF-Connecting-IP", ip)
			}
			respond := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			allow := IPAllowList(ParseCIDRList([]string{client}), respond)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := stripPort(r.RemoteAddr); got != tc.want {
					t.Errorf("client address = %q, want %q", got, tc.want)
				}
				if len(r.Header.Values(cloudflare.OriginAuthHeader)) != 0 {
					t.Error("origin credential reached downstream")
				}
				allow.ServeHTTP(w, r)
			})
			rec := httptest.NewRecorder()
			TrustedRealIP(ParseCIDRList([]string{"172.18.0.0/16"}), nil)(
				CloudflareIP(func() bool { return tc.enabled }, tc.configured)(handler),
			).ServeHTTP(rec, req)
			wantStatus := http.StatusNotFound
			if tc.want == client {
				wantStatus = http.StatusNoContent
			}
			if rec.Code != wantStatus {
				t.Errorf("allowlist status = %d, want %d", rec.Code, wantStatus)
			}
		})
	}
}
