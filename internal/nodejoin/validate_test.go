package nodejoin

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateJoinRequest(t *testing.T) {
	for _, c := range []struct {
		host, ip string
		wantIP   string
		ok       bool
	}{
		{"", "", "", true},
		{"fra.proxy.example.com", "203.0.113.10", "203.0.113.10", true},
		{"edge1", "10.0.0.5", "10.0.0.5", true},
		{"caddy-a", "", "", true}, // single-label names: LAN and integration stacks
		{"node2", "", "", true},
		{"", "2001:db8::1", "2001:db8::1", true},
		{"", "::ffff:203.0.113.10", "203.0.113.10", true},
		{"", "nope", "", false},
		{"", "0.0.0.0", "", false},
		{"", "::", "", false},
		{"", "::ffff:0.0.0.0", "", false},
		{"", "127.0.0.1", "", false},
		{"", "::ffff:127.0.0.1", "", false},
		{"", "::1", "", false},
		{"", "169.254.1.1", "", false},
		{"", "fe80::1", "", false},
		{"", "fe80::1%eth0", "", false},
		{"", "224.0.0.1", "", false},
		{"", "ff02::1", "", false},
		{"", " 203.0.113.10", "", false},
		{"bad host", "", "", false},
		{"-lead.example.com", "", "", false},
		{"a..b", "", "", false},
		{"under_score.example.com", "", "", false},
		{"203.0.113.10", "", "", false},
		{"x.example.com/path", "", "", false},
		{strings.Repeat("a", 64) + ".com", "", "", false},
		{strings.Repeat("a.", 127) + "com", "", "", false},
	} {
		ip, err := validateJoinRequest(JoinRequest{PublicHostname: c.host, PublicIP: c.ip})
		if c.ok {
			if err != nil || ip != c.wantIP {
				t.Errorf("(%q, %q): got (%q, %v), want (%q, nil)", c.host, c.ip, ip, err, c.wantIP)
			}
			continue
		}
		if !errors.Is(err, ErrInvalidJoinRequest) {
			t.Errorf("(%q, %q): got err %v, want ErrInvalidJoinRequest", c.host, c.ip, err)
		}
	}
}
