package auth

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"
)

const (
	// APIKeyAllowlistMax caps the number of ranges on one key.
	APIKeyAllowlistMax = 32
	// Size of api_keys.allowed_cidrs (migration 00209).
	apiKeyAllowlistBytes = 2048
	// Bad entries are echoed in a redirect URL, so keep them short.
	allowlistEchoRunes = 64
)

// ErrAPIKeyIPDenied means the key exists but may not be used from this address.
// It wraps ErrAPIKeyInvalid so callers answer exactly as for a bad key.
var ErrAPIKeyIPDenied = fmt.Errorf("address not in the key's allowlist: %w", ErrAPIKeyInvalid)

// ErrAPIKeyAllowlistTooLong reports a list over the entry or column limit.
var ErrAPIKeyAllowlistTooLong = errors.New("api key allowlist too long")

// APIKeyAllowlistEntryError names the entry that is not an address or CIDR.
type APIKeyAllowlistEntryError struct{ Entry string }

func (e *APIKeyAllowlistEntryError) Error() string {
	return fmt.Sprintf("invalid address or CIDR range %q", e.Entry)
}

// ParseAPIKeyAllowlist turns user input (one entry per line or comma
// separated) into the stored form: masked, deduplicated CIDRs joined by commas.
// Blank input returns "", which allows any address.
func ParseAPIKeyAllowlist(input string) (string, error) {
	var out []string
	seen := map[netip.Prefix]bool{}
	for entry := range strings.FieldsFuncSeq(input, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		p, ok := parseAllowlistEntry(entry)
		if !ok {
			return "", &APIKeyAllowlistEntryError{Entry: shortEntry(entry)}
		}
		if seen[p] {
			continue
		}
		if len(out) == APIKeyAllowlistMax {
			return "", ErrAPIKeyAllowlistTooLong
		}
		seen[p] = true
		out = append(out, p.String())
	}
	list := strings.Join(out, ",")
	if len(list) > apiKeyAllowlistBytes {
		return "", ErrAPIKeyAllowlistTooLong
	}
	return list, nil
}

func parseAllowlistEntry(s string) (netip.Prefix, bool) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil { // also rejects zones
			return p, false
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return p, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		// Shorter than /96 spans more than the mapped IPv4 space and could
		// never match an unmapped caller.
		if p.Bits() < 96 {
			return p, false
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}

func shortEntry(s string) string {
	s = strings.ToValidUTF8(s, "?")
	if utf8.RuneCountInString(s) > allowlistEchoRunes {
		return string([]rune(s)[:allowlistEchoRunes]) + "..."
	}
	return s
}

// apiKeyIPAllowed matches clientIP against a stored list. Only the exact empty
// string means any address; an unreadable IP or any malformed entry denies,
// even when another entry matches.
func apiKeyIPAllowed(stored, clientIP string) bool {
	if stored == "" {
		return true
	}
	ip, err := netip.ParseAddr(clientIP)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	match := false
	for entry := range strings.SplitSeq(stored, ",") {
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			return false
		}
		match = match || p.Contains(ip)
	}
	return match
}
