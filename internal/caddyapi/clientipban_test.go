package caddyapi

import (
	"strings"
	"testing"
)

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
