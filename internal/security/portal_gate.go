package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

const (
	PortalGateKeyLabel    = "portal-gate"
	PortalGateHeaderToken = "X-Hpg-Portal-Token"
	PortalGateHeaderNode  = "X-Hpg-Portal-Node"
	PortalGateHeaderRoute = "X-Hpg-Portal-Route"
)

// PortalGateScope binds a gate to the stored host and path configuration.
// A host or path edit invalidates the old gate without reimplementing
// Caddy's path matcher in the verifier.
type PortalGateScope struct {
	Domain, Aliases, AliasesVerified, PathPrefix string
}

func (s PortalGateScope) Token(key []byte, nodeID, routeID int64) string {
	if len(key) == 0 || nodeID <= 0 || routeID <= 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "portal-gate:v1:%d:%d:%q:%q:%q:%q", nodeID, routeID,
		s.Domain, s.Aliases, s.AliasesVerified, s.PathPrefix)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s PortalGateScope) Verify(key []byte, nodeID, routeID int64, token string) bool {
	want := s.Token(key, nodeID, routeID)
	return want != "" && hmac.Equal([]byte(want), []byte(token))
}
