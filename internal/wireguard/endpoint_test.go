package wireguard

import "testing"

// The endpoint lands in every node's wg0.conf and the join script, so only a
// plain host:port may pass.
func TestValidateEndpoint(t *testing.T) {
	for ep, ok := range map[string]bool{
		"vpn.example.com:51820":              true,
		"vpn.example.com.:51820":             true,
		"203.0.113.7:51820":                  true,
		"[2001:db8::1]:51820":                true,
		"vpn:1":                              true,
		"vpn_1.example.com:51820":            false,
		"vpn.example.com":                    false,
		"vpn.example.com:0":                  false,
		"vpn.example.com:65536":              false,
		"vpn.example.com:+51820":             false,
		"vpn example.com:51820":              false,
		"vpn.example.com:51820\nPostUp = id": false,
		`"vpn.example.com":51820`:            false,
		"-vpn.example.com:51820":             false,
		"vpn..example.com:51820":             false,
		":51820":                             false,
	} {
		if err := ValidateEndpoint(ep); (err == nil) != ok {
			t.Errorf("ValidateEndpoint(%q) = %v, want ok=%t", ep, err, ok)
		}
	}
}
