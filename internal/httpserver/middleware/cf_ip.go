package middleware

import (
	"crypto/sha256"
	"crypto/subtle"
	"net"
	"net/http"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/cloudflare"
)

// TrustFunc reports whether the operator enabled Cloudflare IP handling.
type TrustFunc func() bool

// CloudflareIP honors CF-Connecting-IP only with both a Cloudflare hop and
// the operator's origin credential. Run after TrustedRealIP so a controlled
// reverse proxy can identify the Cloudflare hop using X-Forwarded-For.
func CloudflareIP(trust TrustFunc, originSecret string) func(http.Handler) http.Handler {
	expected := sha256.Sum256([]byte(originSecret))
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			credentials := r.Header.Values(cloudflare.OriginAuthHeader)
			r.Header.Del(cloudflare.OriginAuthHeader)
			if len(originSecret) >= 32 && len(credentials) == 1 &&
				trust != nil && trust() && inAnyCIDR(stripPort(r.RemoteAddr), cloudflare.EdgeIPNets()) {
				provided := sha256.Sum256([]byte(credentials[0]))
				if subtle.ConstantTimeCompare(provided[:], expected[:]) == 1 {
					ips := r.Header.Values("CF-Connecting-IP")
					if len(ips) == 1 {
						if ip := net.ParseIP(strings.TrimSpace(ips[0])); ip != nil {
							r.RemoteAddr = ip.String()
						}
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
