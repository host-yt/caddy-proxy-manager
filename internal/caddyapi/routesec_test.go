package caddyapi

import (
	"encoding/json"
	"strings"
	"testing"
)

// A stored TTL wider than six digits used to index past itoa's fixed buffer
// and panic, aborting the config build for every route on the node.
func TestLargeCacheTTLDoesNotPanic(t *testing.T) {
	r := Route{ID: "4", Hosts: []string{"c.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 80,
		CacheEnabled: true, CachePublic: true, CacheModuleAvailable: true, CacheTTLSeconds: 10000000}
	if s := mustJSON(r); !strings.Contains(s, `"ttl":"10000000s"`) {
		t.Errorf("TTL not rendered: %s", s)
	}
}

// An https panel URL used to be dialed in plaintext on :443, so an on-path
// attacker could read the route token and answer 2xx to any role check.
func TestMTLSRBACCallbackUsesTLSForHTTPS(t *testing.T) {
	rules := []MTLSPathRule{{PathPattern: "/admin/*", RequiredRole: "admin"}}
	tlsGate := mustJSONAny(t, buildMTLSRBAC(Route{ID: "5", PanelBaseURL: "https://panel.example.com", MTLSPathRules: rules}))
	if !strings.Contains(tlsGate, `"dial":"panel.example.com:443"`) ||
		!strings.Contains(tlsGate, `"transport":{"protocol":"http","tls":{"server_name":"panel.example.com"}}`) {
		t.Errorf("https callback must use verified TLS: %s", tlsGate)
	}
	plain := mustJSONAny(t, buildMTLSRBAC(Route{ID: "5", PanelBaseURL: "http://app:8080", MTLSPathRules: rules}))
	if strings.Contains(plain, `"transport"`) {
		t.Errorf("http callback keeps the default transport: %s", plain)
	}
}

func mustJSONAny(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Visitor bans and allow lists must test the client address Caddy resolved
// through its trusted proxies (Cloudflare), not the edge peer: a banned
// visitor would walk through any unlisted edge, and an allow list would have
// to list the edge ranges, letting every Cloudflare visitor in.
func TestVisitorIPListsMatchClientIP(t *testing.T) {
	for name, r := range map[string]Route{
		"always-block list": {GeoBlockCIDRs: "198.51.100.7"},
		"access deny":       {AccessDeny: []string{"198.51.100.7"}},
		"access allow":      {AccessBlockAll: true, AccessAllow: []string{"198.51.100.7"}},
		"maintenance allow": {MaintenanceMode: true, MaintenanceAllow: []string{"198.51.100.7"}},
		"geo allow":         {GeoMode: "deny", GeoCountries: "PL", GeoAllowCIDRs: "198.51.100.7", GeoModuleAvailable: true},
		"geo allow closed":  {GeoMode: "deny", GeoCountries: "PL", GeoAllowCIDRs: "198.51.100.7", GeoFailClosed: true},
	} {
		r.ID, r.Hosts, r.UpstreamIP, r.UpstreamPort = "3", []string{"b.example.com"}, "10.0.0.5", 80
		s := mustJSON(r)
		if !strings.Contains(s, `{"client_ip":{"ranges":["198.51.100.7"]}}`) || strings.Contains(s, `"remote_ip"`) {
			t.Errorf("%s must match client_ip: %s", name, s)
		}
	}
}
