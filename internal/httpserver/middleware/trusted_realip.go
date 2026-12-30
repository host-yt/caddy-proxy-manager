package middleware

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// PanelHTTPS needs the socket peer before TrustedRealIP rewrites RemoteAddr.
func PanelHTTPS(trusted []*net.IPNet) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			section, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
			if r.TLS == nil && (section == "auth" || section == "admin" || section == "app") {
				proto := r.Header.Values("X-Forwarded-Proto")
				if len(proto) != 1 || !strings.EqualFold(proto[0], "https") || !inAnyCIDR(stripPort(r.RemoteAddr), trusted) {
					http.Error(w, "HTTPS required for panel access", http.StatusForbidden)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// TrustedRealIP rewrites r.RemoteAddr from X-Forwarded-For / X-Real-IP /
// True-Client-IP only when the immediate peer is in `trustedCIDRs`. This
// replaces chi's stock RealIP, which honors those headers unconditionally
// - i.e. lets any direct caller spoof their IP for audit + brute-force
// lockouts when the panel is exposed without a reverse proxy.
//
// Pass the parsed APP_TRUSTED_PROXIES list. Empty list = no proxy trusted,
// headers are ignored regardless of where the request came from. This is
// the safer default: operators must explicitly opt-in by listing their
// edge proxy CIDR.
//
// HPG-SEC-005: a trusted peer is trusted to relay XFF correctly, not to
// hand us an arbitrary client-set header verbatim. X-Forwarded-For is an
// append-only chain a well-behaved proxy (including our own bundled Caddy)
// grows by adding the address it actually saw, so walking it right-to-left
// past every trusted hop yields a value the client cannot dictate even
// though the header itself started life client-settable. True-Client-IP and
// X-Real-IP are single-value headers with no such chain - a client sets the
// whole thing - so they are honored only for the specific header names the
// operator names in `trustHeaders` (nil/empty = none), the same "model the
// proxy chain explicitly" approach CloudflareIP already uses for
// CF-Connecting-IP (see cf_ip.go): a real edge proxy that overwrites one of
// these before forwarding is opted in by name, nothing is trusted blindly.
func TrustedRealIP(trustedCIDRs []*net.IPNet, trustHeaders map[string]bool) func(http.Handler) http.Handler {
	return TrustedRealIPWithPortal(trustedCIDRs, trustHeaders, nil)
}

// TrustedRealIPWithPortal additionally accepts XFF from approved portal relays.
func TrustedRealIPWithPortal(trustedCIDRs []*net.IPNet, trustHeaders map[string]bool, relay func(*http.Request, string) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			peer := stripPort(r.RemoteAddr)
			lines := r.Header.Values("X-Forwarded-For")
			if !inAnyCIDR(peer, trustedCIDRs) {
				// Untrusted peer must not dictate the host: portal resolves the
				// protected host from X-Forwarded-Host. Strip only when a trusted
				// list exists, else unconfigured setups behind Caddy break.
				if len(trustedCIDRs) > 0 {
					r.Header.Del("X-Forwarded-Host")
				}
				if len(lines) == 0 || relay == nil || !strings.HasPrefix(r.URL.Path, "/hpg-portal/") || !relay(r, peer) {
					next.ServeHTTP(w, r)
					return
				}
			}
			if len(lines) > 0 {
				// An invalid hop ends the verifiable chain.
				parts := strings.Split(strings.Join(lines, ","), ",")
				// Only a fully trusted chain from a trusted proxy may fall through
				// to the opted-in headers; a portal relay never gains them.
				allTrusted := inAnyCIDR(peer, trustedCIDRs)
				for i := len(parts) - 1; i >= 0; i-- {
					cand := forwardedIP(strings.TrimSpace(parts[i]))
					if cand == "" {
						allTrusted = false
						break
					}
					if !inAnyCIDR(cand, trustedCIDRs) {
						r.RemoteAddr = cand
						allTrusted = false
						break
					}
				}
				if !allTrusted {
					next.ServeHTTP(w, r)
					return
				}
			}
			if trustHeaders["True-Client-IP"] {
				if ip := strings.TrimSpace(r.Header.Get("True-Client-IP")); ip != "" && net.ParseIP(ip) != nil {
					r.RemoteAddr = ip
					next.ServeHTTP(w, r)
					return
				}
			}
			if trustHeaders["X-Real-IP"] {
				if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" && net.ParseIP(ip) != nil {
					r.RemoteAddr = ip
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func forwardedIP(hop string) string {
	ip, err := netip.ParseAddr(hop)
	if err != nil {
		ap, err := netip.ParseAddrPort(hop)
		if err != nil {
			return ""
		}
		ip = ap.Addr()
	}
	if ip.Zone() != "" {
		return ""
	}
	return ip.Unmap().String()
}

// ParseTrustHeaders builds the trustHeaders set TrustedRealIP takes from the
// operator-supplied header name list (env APP_TRUST_REALIP_HEADERS). Only
// True-Client-IP and X-Real-IP are recognized; anything else is ignored -
// there is no handler for a third one to enable.
func ParseTrustHeaders(names []string) map[string]bool {
	out := make(map[string]bool, len(names))
	for _, n := range names {
		switch {
		case strings.EqualFold(strings.TrimSpace(n), "True-Client-IP"):
			out["True-Client-IP"] = true
		case strings.EqualFold(strings.TrimSpace(n), "X-Real-IP"):
			out["X-Real-IP"] = true
		}
	}
	return out
}

// denyAll matches no address (Contains is false for a nil IP/mask). It keeps
// a list non-empty so IPAllowList denies instead of falling open.
var denyAll = &net.IPNet{}

// ParseCIDRList parses a list of CIDR strings into []*net.IPNet. Invalid
// entries are dropped and logged at error level - dropping only narrows an
// allow/trust list. If entries were supplied but none parse, it returns a
// deny-all list: a typo must never turn a configured allowlist into "open"
// (#54). Only a genuinely empty setting yields an empty (unrestricted) list.
func ParseCIDRList(in []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(in))
	supplied := false
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		supplied = true
		raw := s
		// Allow bare IPs ("10.0.0.5") as /32 or /128.
		if !strings.Contains(s, "/") {
			if ip := net.ParseIP(s); ip != nil {
				if ip.To4() != nil {
					s += "/32"
				} else {
					s += "/128"
				}
			}
		}
		_, ipn, err := net.ParseCIDR(s)
		if err != nil {
			slog.Error("invalid CIDR in IP allow/trust list, entry ignored", "entry", raw, "err", err)
			continue
		}
		out = append(out, ipn)
	}
	if supplied && len(out) == 0 {
		slog.Error("IP allow/trust list has no valid entries, denying all addresses", "entries", in)
		return []*net.IPNet{denyAll}
	}
	return out
}

func inAnyCIDR(host string, cidrs []*net.IPNet) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, c := range cidrs {
		if c.Contains(ip) {
			return true
		}
	}
	return false
}

func stripPort(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return strings.Trim(addr, "[]")
}

// IPAllowList wraps `next` so it only fires when the peer's IP matches one
// of the supplied CIDRs. An empty `allow` slice keeps the handler open -
// callers should pass a non-empty list to actually restrict access.
func IPAllowList(allow []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(allow) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		if inAnyCIDR(stripPort(r.RemoteAddr), allow) {
			next.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}
