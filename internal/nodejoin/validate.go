package nodejoin

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// ErrInvalidJoinRequest marks a join body whose fields fail validation. The
// handler answers it with 400 and the message, without consuming the token.
var ErrInvalidJoinRequest = errors.New("invalid join request")

// normalizePublicIP validates public_ip and returns its canonical form. Empty
// stays empty. The address must be usable from the outside: no unspecified,
// loopback, link-local, multicast or zoned addresses.
func normalizePublicIP(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if len(s) > 45 {
		return "", fmt.Errorf("%w: public_ip is too long", ErrInvalidJoinRequest)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return "", fmt.Errorf("%w: public_ip %q is not an IPv4 or IPv6 address", ErrInvalidJoinRequest, s)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsMulticast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return "", fmt.Errorf("%w: public_ip %s is not a routable address", ErrInvalidJoinRequest, addr)
	}
	return addr.String(), nil
}

// validPublicHostname checks RFC 1123 hostname shape: 1-253 chars, dot
// separated labels of 1-63 letters, digits or hyphens, no hyphen at either
// end of a label. Single-label names are allowed (LAN setups).
func validPublicHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
			default:
				return false
			}
		}
	}
	return true
}

// validateJoinRequest checks the caller-supplied address fields and returns the
// canonical public IP. An empty hostname is left for Redeem to default.
func validateJoinRequest(req JoinRequest) (publicIP string, err error) {
	if req.PublicHostname != "" && !validPublicHostname(req.PublicHostname) {
		return "", fmt.Errorf("%w: public_hostname must be a DNS hostname (letters, digits, hyphens and dots, max 253 chars)", ErrInvalidJoinRequest)
	}
	return normalizePublicIP(req.PublicIP)
}
