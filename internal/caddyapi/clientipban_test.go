package caddyapi

import (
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

// Visitor bans must test the client address Caddy resolved through its
// trusted proxies (Cloudflare), not the edge peer, or a banned visitor walks
// through any edge address that is not itself listed.
func TestVisitorBansMatchClientIP(t *testing.T) {
	for name, r := range map[string]Route{
		"always-block list": {GeoBlockCIDRs: "198.51.100.7"},
		"access deny":       {AccessDeny: []string{"198.51.100.7"}},
	} {
		r.ID, r.Hosts, r.UpstreamIP, r.UpstreamPort = "3", []string{"b.example.com"}, "10.0.0.5", 80
		s := mustJSON(r)
		if !strings.Contains(s, `{"client_ip":{"ranges":["198.51.100.7"]}}`) || strings.Contains(s, `"remote_ip"`) {
			t.Errorf("%s must match client_ip: %s", name, s)
		}
	}
}
