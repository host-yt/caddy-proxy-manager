package caddyapi

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/geoip"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

// Route builders. Produce Caddy JSON config fragments for reverse-proxy routes.
// Reference schema: https://caddyserver.com/docs/json/apps/http/servers/routes/

// authRequestBodyMaxBytes caps request buffering on forward_auth handlers that
// run BEFORE the auth decision - unbounded (-1) lets an unauthenticated client
// pin node memory with an arbitrary-size body.
const authRequestBodyMaxBytes = 10 << 20 // 10 MiB

// BasicAuthUser is one account entry for Caddy's http_basic provider.
type BasicAuthUser struct {
	Username string
	Hash     string // bcrypt hash
}

// Route represents a single host(+path) -> upstream rule.
//
// Kind selects the handler family:
//   - "proxy"    (default) - reverse_proxy to UpstreamIP:UpstreamPort.
//   - "redirect"           - static_response with Location: RedirectURL
//     and status RedirectCode (defaults to 308).
type Route struct {
	ID    string   // app-side route id, used as @id in Caddy config
	Hosts []string // e.g. ["app.customer.com"]
	// WildcardZone: route carries a "*.zone" alias. The host is added only
	// when the node emits that zone's DNS-01 policy (cert exists to serve it).
	WildcardZone string
	PathPrefix   string // optional, e.g. "/api"
	UpstreamIP   string // backend IP or hostname
	UpstreamPort int
	// IsPanelSelfRoute marks the panel's own self-bootstrap route (see
	// routes.Service.panelRoute). HPG-SEC-005: the docker-bridge peer that
	// reaches this route is trusted, so any inbound True-Client-IP /
	// X-Real-IP is a client claim carried straight through unless we act -
	// strip both and stamp a canonical one from Caddy's own client_ip.
	IsPanelSelfRoute bool
	// BackendResolver: when UpstreamIP is a hostname, emit dynamic_upstreams.a
	// using this resolver IP (e.g. peer tunnel IP that runs dnsmasq).
	BackendResolver string
	// A bound container name can require the local peer's DNS.
	// These policy inputs are never emitted into the Caddy config.
	ResolveNodeSide bool
	TunnelBound     bool
	// http (default) or https → BuildRoute adds transport.tls when https.
	UpstreamScheme string
	// UpstreamSkipTLSVerify disables upstream cert verification.
	// Needed for self-signed backends (Portainer, internal services).
	UpstreamSkipTLSVerify bool
	WebSocket             bool
	ForceHTTPS            bool
	HTTP2                 bool
	HTTP3                 bool
	Headers               map[string]string // custom upstream request headers

	Kind         string // "" / "proxy" / "redirect"
	RedirectURL  string
	RedirectCode int

	CacheEnabled    bool
	CacheTTLSeconds int
	// CachePublic is the explicit "this content does not depend on the caller"
	// opt-in. Without it a cached route is only ever advertised as `private`,
	// because the panel cannot see auth the upstream does itself (cookie
	// session, bearer, API key header). Ignored when the route is auth-gated or
	// audience-restricted. Not yet wired to the DB/UI: defaults to off.
	CachePublic bool
	// CacheVary lists request header names that should be part of the
	// cache key (Souin emits one cached entry per distinct combination).
	// Use this for routes that need cache-by-Accept-Encoding or
	// cache-by-Accept-Language; credential headers are always added on top.
	CacheVary []string
	// CacheModuleAvailable mirrors NodeSettings.CacheModuleAvailable so
	// BuildRoute can decide whether to emit the real cache handler or
	// fall back to header-only hints. Without this gate, stock caddy
	// rejects the entire route on first push.
	CacheModuleAvailable bool

	// MaintenanceMode short-circuits all traffic with a 503 + HTML body so
	// the operator can take a backend down without dropping the route. Only
	// MaintenanceAllow addresses get past the page (see maintenanceWrap).
	MaintenanceMode    bool
	MaintenanceMessage string // optional plain-text shown inside the page

	// AccessAllow / AccessDeny build a per-route IP allow/deny list using
	// Caddy's IP matchers. Each entry is a CIDR or single IP. Both lists
	// match client_ip: the visitor behind a trusted proxy such as Cloudflare,
	// or the connection peer when no proxy is trusted. Deny
	// is evaluated first (denies short-circuit with 403); allow then
	// gates the remainder (empty allow = allow all not denied). Mirrors
	// NPM's access-list feature, just driven from JSON config instead of
	// nginx snippets.
	AccessAllow    []string
	AccessDeny     []string
	AccessBlockAll bool
	// MaintenanceAllow: IPs that skip the maintenance page and run the
	// route's regular handler chain (every gate included). Empty = everyone
	// gets the maintenance page.
	MaintenanceAllow []string
	// BasicAuthUser + BasicAuthBcrypt drive Caddy's basic_auth handler.
	// Empty means no auth gate. Hash format must be bcrypt (cost ≥ 10).
	BasicAuthUser   string
	BasicAuthBcrypt string
	// BasicAuthUsers overrides single-user fields when non-empty.
	BasicAuthUsers []BasicAuthUser
	// SSO forward-auth (Authentik / Authelia / generic). Empty
	// SSOProviderURL = no SSO gate. CopyHeaders is a list of response
	// headers from the auth subrequest to forward to upstream (e.g.
	// X-Authentik-Username). TrustedProxies caps which networks may
	// set X-Forwarded-* on the auth subrequest.
	SSOProviderURL    string
	SSOCopyHeaders    []string
	SSOTrustedProxies []string
	// SSOPaths / SSOHosts narrow the SSO gate to a subset of paths or
	// hosts. Empty = gate the entire route. Both filters combine as AND:
	// e.g. SSOPaths=["/admin/*"] + SSOHosts=["s1.example.com"] means
	// "only s1.example.com requests under /admin/* go through SSO".
	SSOPaths []string
	SSOHosts []string
	// SSOResolver: when set, the SSO provider hostname is resolved via
	// this DNS resolver IP (e.g. WG peer IP that runs dnsmasq). Lets the
	// forward_auth subrequest reach an IdP that lives on a remote
	// tunnel-only network instead of going over the public internet.
	SSOResolver string
	// SSOStrictMode extends the SSO gate to ALL HTTP methods (not just GET/HEAD)
	// and returns 401 JSON when the IdP replies with a redirect (3xx) instead of
	// passing the redirect through to the client. This is the only mode that
	// actually authenticates every request; new routes default to it
	// (routes.Service.Create). When false, the gate is permissive/document-only:
	// it checks GET/HEAD page loads and lets every other method and every
	// XHR/fetch subresource request through with no auth check at all - it
	// exists for browser apps with their own API auth layer, not as a weaker
	// form of real protection (HPG-SEC-003).
	SSOStrictMode bool

	// External marks a reverse_proxy route whose upstream is an allowlisted
	// EXTERNAL HTTPS origin (e.g. adm.tools), reached from the node's egress
	// IP. When set, BuildRoute emits tls.server_name (SNI) + a Host rewrite,
	// verifies the upstream cert (never skip-verify), and - with ProxySecret -
	// prepends an inbound bearer gate. Not for internal/customer backends.
	External bool
	// ExternalWildcard: External allowed only via a "*.zone" entry. Panel-side
	// policy, never emitted: the panel pins its dial to a screened public address.
	ExternalWildcard bool
	// UpstreamSNI / UpstreamHostHeader: the SNI sent on the upstream TLS
	// handshake and the Host header sent upstream. Empty falls back to
	// UpstreamIP (the external FQDN).
	UpstreamSNI        string
	UpstreamHostHeader string
	// PinnedSNI holds the hostname this route's dial address was pinned from,
	// so an https backend still gets its own name in SNI and certificate
	// verification after the dial target became a literal address.
	PinnedSNI string
	// ProxySecret is the plaintext inbound bearer the node enforces before
	// proxying an External route (panel decrypts it at build time; never
	// logged). Empty disables the gate - the allowlist still applies.
	ProxySecret string

	// ErrorBranding is propagated from NodeSettings so per-route
	// static_response handlers (maintenance) can render the brand-aware
	// HTML page.
	ErrorBranding ErrorBranding

	// Per-route MAINTENANCE (503) page override only. When CustomErrorOverride
	// is set, CustomErrorBranding replaces the node-wide ErrorBranding for this
	// route's maintenance static_response, and a non-empty CustomErrorHTML is
	// used verbatim as that body (admin-scoped; capped + not template-expanded
	// at save time). Generic error pages for other statuses (404/502/504, built
	// by buildErrorRoutes) still use the node-wide ErrorBranding.
	CustomErrorOverride bool
	CustomErrorHTML     string
	CustomErrorBranding ErrorBranding

	// PortalPublicPaths lists the Caddy path matchers an operator has declared
	// public for this route; GET/HEAD requests matching one skip the portal
	// gate. EMPTY BY DEFAULT: the path a resource sits under is not proof it is
	// public, so there are no implicit exceptions (HPG-003).
	PortalPublicPaths []string
	// PortalNoGrants distinguishes "verifier missing" from "protection on with
	// an empty grant set" in the fail-closed denial an operator sees.
	PortalNoGrants bool

	// CustomHandlers is a JSON-encoded array of additional Caddy handler
	// objects (e.g. rate_limit, request_body, encode). They run BEFORE
	// the proxy/redirect/maintenance primary in declaration order so the
	// admin can shape requests on the way in. Empty string skips.
	// Validated at save time (must be valid JSON of type []object) so a
	// typo can't take the whole node down.
	CustomHandlers string

	// CompressDisabled opts a route out of the stock `encode` handler.
	// Default false = gzip+zstd on. Set true when the upstream already
	// compresses or streams binary that must not be buffered.
	CompressDisabled bool

	// StripPathPrefix drops PathPrefix from the request path before proxying;
	// UpstreamPathPrefix is then prepended (e.g. the origin's own base path).
	StripPathPrefix    bool
	UpstreamPathPrefix string

	// Upstreams, when len>0, OVERRIDES the single UpstreamIP/UpstreamPort dial
	// for plain internal proxy routes (one {"dial":"host:port"} per element,
	// in order). Ignored for External and BackendResolver routes.
	Upstreams []Upstream
	// LocationRules are ordered path-specific overrides evaluated before the
	// default route target. They let operators model /api or /assets routing
	// without dropping into raw Caddy JSON.
	LocationRules []LocationRule
	// LBPolicy: "" | "round_robin" | "least_conn" | "ip_hash" |
	// "weighted_round_robin" | "uri_hash" | "header" | "cookie" |
	// "random" | "random_choose" | "client_ip_hash" | "query" | "first".
	LBPolicy string
	// WeightedLBAvailable gates weighted_round_robin (not guaranteed stock).
	// When false and LBPolicy=="weighted_round_robin" the builder downgrades
	// to round_robin so stock Caddy never rejects the /load.
	WeightedLBAvailable bool
	// LBHeaderField is the request header name used by the "header" lb policy,
	// and the query-parameter name for the "query" policy (same input field).
	LBHeaderField string
	// LBCookieName is the cookie name for the "cookie" lb policy.
	LBCookieName string
	// LBCookieSecret is the optional HMAC secret for the "cookie" lb policy.
	LBCookieSecret string
	// LBTryDurationMs: total time (ms) Caddy may spend retrying across all
	// upstreams. 0 falls back to the 5s default.
	LBTryDurationMs int
	// LBTryIntervalMs: delay (ms) between retry attempts. 0 = no inter-attempt delay.
	LBTryIntervalMs int
	// DialTimeoutMs: per-route dial timeout override (0 = use default 10s).
	DialTimeoutMs int
	// ResponseHeaderTimeoutMs: per-route response header timeout (0 = no limit).
	ResponseHeaderTimeoutMs int

	// Active health check; HealthURI=="" disables it.
	HealthURI          string
	HealthIntervalSecs int
	HealthTimeoutSecs  int
	HealthExpectStatus int // 0 => omit expect_status
	HealthFails        int
	// Passive health check.
	HealthPassive          bool
	HealthFailDurationSecs int
	HealthMaxFails         int

	// Rate limiting (mholt/caddy-ratelimit, non-stock). Emitted only when
	// RateLimitEnabled AND RateLimitModuleAvailable, else stock Caddy rejects
	// the unknown handler and the node goes offline.
	RateLimitEnabled         bool
	RateLimitWindow          string // Go duration, default "1m"
	RateLimitMaxEvents       int    // default 100
	RateLimitKey             string // Caddy placeholder, default per client IP
	RateLimitModuleAvailable bool

	// WAF (corazawaf/coraza-caddy, non-stock). Emitted only when WAFEnabled AND
	// WAFModuleAvailable. WAFBlocking false = detection-only (log, never block).
	WAFEnabled         bool
	WAFBlocking        bool
	WAFDirectives      string // extra SecLang, emitted after the CRS include so overrides apply
	WAFModuleAvailable bool
	// WAFFailOpen (waf.fail_open): serve a blocking-mode route without the WAF
	// when the node lacks Coraza. Default false = the route answers 503.
	WAFFailOpen bool

	// Geo blocking (maxmind/caddy-maxmind-geolocation, non-stock). GeoMode is
	// "off" | "allow" | "deny"; GeoCountries is a CSV of ISO alpha-2 codes.
	// Emitted only when GeoMode!=off AND GeoCountries non-empty AND
	// GeoModuleAvailable, else stock Caddy rejects the matcher and the node
	// goes offline.
	GeoMode            string
	GeoCountries       string
	GeoModuleAvailable bool
	GeoResponseCode    int    // HTTP status for blocked requests (0 = use 403)
	GeoFailClosed      bool   // block all traffic when GeoIP module unavailable
	GeoAllowCIDRs      string // comma-separated CIDRs/IPs that bypass country block
	GeoContinents      string // comma-sep continent codes (ISO: AF AN AS EU NA OC SA)
	GeoBlockCIDRs      string // comma-sep CIDRs/IPs to always block, independent of geo mode
	// Geo-block response customisation (resolved per-host from the owning
	// client, else the panel default). GeoBlockAction is "" (plain status
	// body) | "page" (branded HTML) | "redirect" (302 to GeoRedirectURL).
	GeoBlockAction   string
	GeoRedirectURL   string
	GeoBlockTitle    string
	GeoBlockMessage  string
	GeoBlockBranding ErrorBranding // logo + bg + brand for the "page" action

	// OutboundIPMode: "default" = OS picks; "fixed"/"random" = bind transport
	// local_address to OutboundIP so the connection leaves via a specific NIC IP.
	OutboundIPMode string
	OutboundIP     string // bare IP present on the node NIC

	// DNSResolverIP: when set, upstream hostname resolution uses this custom
	// resolver (e.g. a private dnsmasq or CoreDNS IP). Emitted into
	// dynamic_upstreams.resolver.addresses (port 53). Takes priority over
	// DNSResolverViaWGPeerID when both are non-empty.
	DNSResolverIP string
	// DNSResolverViaWGPeerID: resolved at build time to a WG peer's assigned_ip;
	// used as the DNS resolver for dynamic_upstreams when DNSResolverIP is empty.
	DNSResolverViaWGPeerIP string
	// DNSAddressFamily: "any"/"ipv4" -> Caddy source "a" (A/IPv4 only), "ipv6" -> "aaaa".
	// "any" and "ipv4" both emit A records; there is no mixed A+AAAA source in Caddy.
	DNSAddressFamily string

	// Built-in forward-auth portal. PortalProtect gates the route through the
	// panel's own verifier (a self-hosted alternative to external SSO). The
	// verify subrequest + login UI are dialed at PortalDial (the panel, same
	// host:port the self-bootstrap route uses). PortalTLS selects https on
	// that dial. Empty PortalDial cannot serve the route at all: BuildRoute
	// denies it rather than falling through to the naked upstream.
	PortalProtect bool
	PortalDial    string // panel host:port reachable from the node
	PortalTLS     bool   // dial the panel over https
	PortalSNI     string // SNI for the panel TLS handshake (panel public host)
	// PortalDenyOnMisconfig: operator asked for portal protection but the
	// verifier dial is unavailable - serve a deny page, never the backend.
	PortalDenyOnMisconfig bool

	// mTLS client-cert enforcement. When RequireClientCert is set AND
	// MTLSCACertPEM is non-empty, BuildNodeConfig emits a TLS connection
	// policy (matched by this route's Hosts via SNI) that requires + verifies
	// a client cert chaining to the given CA. Enforcement is at the TLS layer
	// (apps.http.servers.srv0.tls_connection_policies), not a route handler.
	// Empty PEM = no enforcement (fail open is acceptable: the CA was deleted,
	// and we never want a missing trust anchor to brick the whole node /load).
	RequireClientCert bool
	MTLSCACertPEM     string // PEM bundle of the trust-anchor CA cert
	// MTLSDenyOnMisconfig: require_client_cert=1 but no policy can be emitted
	// (SSL off / no active CA / unparsable PEM) and mtls.fail_open=0 - deny
	// instead of serving the upstream with no client-cert requirement.
	MTLSDenyOnMisconfig bool
	// TargetRejected: a dial target this route needs (primary backend or SSO
	// provider) failed emission-time screening. The route still claims its
	// host/path with a 503 so a broader route cannot serve it instead.
	TargetRejected bool
	// MTLSRevokedFingerprints: SHA-256 (hex) of this CA's revoked, unexpired
	// leaves; requests presenting one get a 403.
	MTLSRevokedFingerprints []string

	// TLSPQOnly pins this route's TLS connection policy to the hybrid
	// post-quantum group (x25519mlkem768) and TLS 1.3. Opt-in: a client
	// without ML-KEM fails the handshake instead of negotiating classical
	// X25519, so it shares the per-SNI policy entry with mTLS (first match
	// wins, one entry per SNI).
	TLSPQOnly bool

	// MTLSPathRules drives per-path RBAC when RequireClientCert is true.
	// Non-empty triggers a forward_auth check subroute before the backend.
	MTLSPathRules []MTLSPathRule
	// PanelBaseURL is the panel base URL reachable from Caddy (e.g. http://app:8080).
	// Used to build the internal mTLS RBAC check URL.
	PanelBaseURL string
	// RBACNodeID / RBACToken authenticate the forward_auth check subrequest to
	// the panel: the token is a MAC over (node, route) issued by the control
	// plane into this node's config only, so a host that merely sits inside the
	// mesh CIDR cannot query the RBAC oracle (MTLS-01).
	RBACNodeID int64
	RBACToken  string
}

// MTLSPathRule defines one path pattern + required role name for mTLS RBAC.
type MTLSPathRule struct {
	PathPattern  string
	RequiredRole string
}

// Upstream is one backend dial target plus its weighted-LB weight.
type Upstream struct {
	Host        string
	Port        int
	Weight      int // only consumed by weighted_round_robin
	MaxRequests int // Caddy max_requests per upstream (0 = unlimited)
	// No per-upstream passive health fields: stock Caddy's reverse_proxy
	// Upstream supports only dial + max_requests. Passive health is pool-level.
}

// LocationRule is a first-class path override inside one host route.
type LocationRule struct {
	Path           string // Caddy path matcher, e.g. "/api/*"
	Action         string // proxy | redirect | block | rewrite
	UpstreamHost   string
	UpstreamPort   int
	UpstreamScheme string
	// PinnedSNI: hostname this rule's dial address was pinned from (see
	// Route.PinnedSNI).
	PinnedSNI    string
	RedirectURL  string
	RedirectCode int
	RewriteURI   string
}

// BuildRoute returns a Caddy route object ready to PATCH into
// /config/apps/http/servers/srv0/routes.
//
// Per-route flags are honoured:
//   - WebSocket=false drops the explicit Upgrade/Connection passthrough so
//     WS connections fall through to a 426 from Caddy's default handler.
//   - ForceHTTPS adds an HTTP→HTTPS upgrade subroute on :80 (Caddy serves
//     the route on both :80 and :443 by default; the subroute returns
//     308 on the cleartext side).
//   - HTTP2 / HTTP3 are protocol toggles surfaced via the server-wide
//     protocols list - see BuildNodeConfig - not per-route.
//
// Example shape produced:
//
//	{
//	  "@id": "route_<id>",
//	  "match": [{"host": ["app.customer.com"], "path": ["/*"]}],
//	  "handle": [
//	    {"handler": "reverse_proxy",
//	     "upstreams": [{"dial": "10.0.0.5:30000"}]}
//	  ],
//	  "terminal": true
//	}
func BuildRoute(r Route) map[string]any {
	return withStreamCloseDelay(buildRoute(r))
}

// RoutePathMatchers returns the paths served by a prefix, or nil for all paths.
func RoutePathMatchers(prefix string, external, strip bool) []string {
	if prefix == "" {
		return nil
	}
	// Compare grants and scope deny routes using the same literal stored path.
	prefix = pathBraceEscaper.Replace(prefix)
	// A stripped prefix must end on a segment boundary: /tok never /tokX.
	if p := strings.TrimSuffix(prefix, "/"); external && strip && p != "" {
		return []string{p, p + "/*"}
	}
	return []string{prefix + "*"}
}

func buildRoute(r Route) map[string]any {
	r, _ = StripTenantCredentialPlaceholders(r)
	// mTLS is a property of the TLS handshake, and srv0 also listens on :80.
	// Derive the cleartext redirect from the enforcement flag itself, not from
	// the stored force_https: this is the one place every row (old, imported,
	// hand-edited) passes through, so no write path can serve an mTLS host's
	// backend over plain HTTP. Client auth on :443 is the connection policy.
	if r.RequireClientCert {
		r.ForceHTTPS = true
	}
	match := map[string]any{"host": r.Hosts}
	if paths := RoutePathMatchers(r.PathPrefix, r.External, r.StripPathPrefix); len(paths) > 0 {
		match["path"] = paths
	}

	// Fail closed: a stored custom chain the allow-list rejects may have been
	// this route's only auth/deny/limit gate, so quarantine the whole route
	// rather than serve the backend it was protecting unguarded.
	if CustomHandlerQuarantine(r) != "" {
		return map[string]any{
			"@id":      "route_" + r.ID,
			"match":    []any{match},
			"handle":   []any{quarantineDenyHandler("custom-handlers")},
			"terminal": true,
		}
	}

	kind := ""
	if TenantTemplateQuarantine(r) != "" {
		kind = "placeholder"
	} else if r.NormalizeCIDRs() != "" {
		kind = "cidr"
	}
	if kind != "" {
		return map[string]any{
			"@id":      "route_" + r.ID,
			"match":    []any{match},
			"handle":   []any{quarantineDenyHandler(kind)},
			"terminal": true,
		}
	}

	// Fail closed: the target was refused, and dropping the route would let a
	// catch-all on the same host serve this path without its policy.
	if r.TargetRejected {
		return map[string]any{
			"@id":      "route_" + r.ID,
			"match":    []any{match},
			"handle":   []any{quarantineDenyHandler("target")},
			"terminal": true,
		}
	}

	// Fail closed: an auth gate the operator enabled could not be emitted, so
	// the domain resolves to a 503 error page instead of the naked upstream.
	// PortalProtect without a dial target is the same condition even if the
	// caller forgot to flag it - the gate cannot be built, so nothing serves.
	if r.MTLSDenyOnMisconfig || r.PortalDenyOnMisconfig || (r.PortalProtect && r.PortalDial == "") ||
		(len(r.MTLSPathRules) > 0 && r.PanelBaseURL == "") || WAFUnenforceable(r) {
		return map[string]any{
			"@id":    "route_" + r.ID,
			"match":  []any{match},
			"handle": []any{misconfigDenyHandler(r)},
			// terminal so no later route (incl. a catch-all) can serve this host.
			"terminal": true,
		}
	}

	var primary map[string]any
	switch r.Kind {
	case "redirect":
		code := r.RedirectCode
		if code == 0 {
			code = 308
		}
		primary = map[string]any{
			"handler":     "static_response",
			"status_code": code,
			"headers": map[string]any{
				"Location": []string{r.RedirectURL},
			},
		}
		// Location is expanded by Caddy's replacer; a target carrying an
		// placeholder outside the tenant allow-list is never emitted (fail closed).
		if ScreenTenantTemplate(r.RedirectURL) != nil {
			primary = map[string]any{
				"handler":     "static_response",
				"status_code": 503,
				"headers": map[string]any{
					"Content-Type":  []string{"text/plain; charset=utf-8"},
					"Cache-Control": []string{"no-store"},
				},
				"body": "Service unavailable: redirect target rejected.\n",
			}
		}
	default:
		primary = map[string]any{"handler": "reverse_proxy"}
		// flush_interval -1 disables response buffering so SSE / chunked /
		// streaming / long-poll upstreams reach the client immediately
		// instead of appearing to hang until Caddy's buffer fills.
		primary["flush_interval"] = -1
		// External consoles (noVNC/KVM): a config reload for another route must
		// not cut a live session. Caddy >= 2.7.
		if r.External && r.WebSocket {
			primary["stream_close_delay"] = "15m"
		}
		// dnsResolver picks the effective resolver IP: direct IP beats peer IP.
		dnsResolver := firstNonEmpty(r.DNSResolverIP, r.DNSResolverViaWGPeerIP)
		if r.BackendResolver != "" {
			// Resolve the backend name via the peer-side resolver (A records).
			// Note: Caddy reverse_proxy uses EITHER dynamic_upstreams OR a
			// static upstreams list, never both. The previous code emitted both
			// and the static "fallback" dialed the RESOLVER ip:port (the DNS
			// server, not the backend) - dead/wrong config. We emit only the
			// dynamic source; Caddy's own retry handles transient DNS misses.
			primary["dynamic_upstreams"] = map[string]any{
				"source":  "a",
				"name":    r.UpstreamIP,
				"port":    itoa(r.UpstreamPort),
				"refresh": "30s",
				"resolver": map[string]any{
					// JoinHostPort brackets IPv6 literals; bare "ip:53" breaks them.
					"addresses": []string{net.JoinHostPort(r.BackendResolver, "53")},
				},
			}
		} else if dnsResolver != "" && net.ParseIP(r.UpstreamIP) == nil {
			// Custom DNS resolver: upstream host is a name, resolve via the
			// given DNS server. Source "aaaa" for ipv6-only, "a" for all others
			// (ipv4-only and any both use A records; AAAA-only stacks that need
			// "aaaa" source are rare and must explicitly opt in).
			src := "a"
			if r.DNSAddressFamily == "ipv6" {
				src = "aaaa"
			}
			primary["dynamic_upstreams"] = map[string]any{
				"source":  src,
				"name":    r.UpstreamIP,
				"port":    itoa(r.UpstreamPort),
				"refresh": "30s",
				"resolver": map[string]any{
					// JoinHostPort brackets IPv6 literals; bare "ip:53" breaks them.
					"addresses": []string{net.JoinHostPort(dnsResolver, "53")},
				},
			}
		} else if !r.External && len(r.Upstreams) > 0 {
			// Multi-backend pool (plain internal proxy only). Order is
			// significant: weighted_round_robin weights map 1:1 positionally.
			ups := make([]any, 0, len(r.Upstreams))
			for _, u := range r.Upstreams {
				ue := map[string]any{"dial": dial(u.Host, u.Port)}
				// max_requests caps concurrent upstream connections (0 = omit = unlimited).
				if u.MaxRequests > 0 {
					ue["max_requests"] = u.MaxRequests
				}
				// No per-upstream passive health key: stock Caddy's reverse_proxy
				// Upstream has only dial + max_requests, and DisallowUnknownFields
				// rejects the whole /load. Passive health stays pool-level.
				ups = append(ups, ue)
			}
			primary["upstreams"] = ups
		} else {
			primary["upstreams"] = []any{map[string]any{"dial": dial(r.UpstreamIP, r.UpstreamPort)}}
		}
		// Bounded HTTP transport: a dead upstream must fail the dial fast
		// instead of pinning the proxied request. Keep-alive pooling is
		// Caddy's default (32 idle conns/host, 2m idle) so we don't restate it.
		dialTO := "10s"
		// A silent dead backend must fail inside try_duration or the request
		// is never retried on another pool member.
		if len(r.Upstreams) > 1 {
			dialTO = "3s"
		}
		if r.DialTimeoutMs > 0 {
			dialTO = fmt.Sprintf("%dms", r.DialTimeoutMs)
		}
		transport := map[string]any{
			"protocol":     "http",
			"dial_timeout": dialTO,
		}
		if r.ResponseHeaderTimeoutMs > 0 {
			transport["response_header_timeout"] = fmt.Sprintf("%dms", r.ResponseHeaderTimeoutMs)
		}
		// https backend → tls block on the same transport.
		if r.UpstreamScheme == "https" {
			tlsBlock := map[string]any{}
			if r.External {
				// External origins MUST validate against the public CA; only
				// pin SNI so the upstream serves the right cert.
				if sni := firstNonEmpty(r.UpstreamSNI, r.UpstreamHostHeader, r.PinnedSNI, r.UpstreamIP); sni != "" {
					tlsBlock["server_name"] = sni
				}
			} else {
				if r.UpstreamSkipTLSVerify {
					tlsBlock["insecure_skip_verify"] = true
				}
				// Dial is a pinned address: name the origin explicitly so the
				// handshake still uses (and verifies) its hostname.
				if r.PinnedSNI != "" {
					tlsBlock["server_name"] = r.PinnedSNI
				}
			}
			transport["tls"] = tlsBlock
		}
		// "random" is resolved to a concrete IP at build time (static Caddy config
		// cannot do true per-request random; we pin one node IP per route).
		if (r.OutboundIPMode == "fixed" || r.OutboundIPMode == "random") && r.OutboundIP != "" {
			// Caddy's field is local_address; strict unmarshal rejects the whole /load on any other key.
			transport["local_address"] = r.OutboundIP
		}
		primary["transport"] = transport
		// Request headers: user-supplied Headers, plus a Host rewrite for
		// External routes so the origin sees its own hostname (not the node
		// domain). The External Host wins over any user-set "Host".
		set := map[string]any{}
		for k, v := range r.Headers {
			if !ValidUpstreamHeaderName(k) {
				continue
			}
			set[k] = []string{v}
		}
		if r.External {
			if host := firstNonEmpty(r.UpstreamHostHeader, r.PinnedSNI, r.UpstreamIP); host != "" {
				set["Host"] = []string{host}
			}
		}
		request := upstreamRequestHeaders(r)
		if len(set) > 0 {
			request["set"] = set
		}
		if len(request) > 0 {
			primary["headers"] = map[string]any{"request": request}
		}
		// Load balancing + health checks apply only to a plain internal proxy
		// pool. External, WG resolver, and custom DNS resolver routes use
		// dynamic_upstreams which forbids mixing with LB selection_policy.
		hasDynUpstreams := r.BackendResolver != "" || (firstNonEmpty(r.DNSResolverIP, r.DNSResolverViaWGPeerIP) != "" && net.ParseIP(r.UpstreamIP) == nil)
		if !r.External && !hasDynUpstreams {
			if lb := buildLoadBalancing(r); lb != nil {
				primary["load_balancing"] = lb
			}
			if hc := buildHealthChecks(r); hc != nil {
				primary["health_checks"] = hc
			}
		}
	}

	handlers := []any{}
	// Keep legacy prefixes serving unrelated paths. A public catch-all can
	// also share a host with a protected path.
	if !r.IsPanelSelfRoute && !r.PortalProtect {
		var reserved []string
		if OverlapsPortalPath(r.PathPrefix) {
			reserved = []string{"/hpg-portal", "/hpg-portal/*"}
		} else if r.PortalDial != "" && (r.PathPrefix == "" || r.PathPrefix == "/") {
			reserved = []string{"/hpg-portal/oauth/complete"}
		}
		if len(reserved) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "subroute",
				"routes": []any{map[string]any{
					"match":    []any{map[string]any{"path": reserved}},
					"handle":   []any{quarantineDenyHandler("portal-path")},
					"terminal": true,
				}},
			})
		}
	}
	// Strip any client-supplied X-Mtls-Subject before anything else runs. The
	// header is how a verified certificate subject reaches RBAC and the
	// upstream, so a request that sets it itself must not be able to claim an
	// identity. Unconditional: a route without mTLS never legitimately carries
	// it, and only the routes that set it afterwards may do so.
	handlers = append(handlers, map[string]any{
		"handler": "headers",
		"request": map[string]any{
			"delete": []string{"X-Mtls-Subject"},
		},
	})
	// The CA still chains a revoked leaf, so the handshake accepts it; refuse
	// it here, ahead of every other handler.
	if r.RequireClientCert && len(r.MTLSRevokedFingerprints) > 0 {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{map[string]any{
				"match": []any{map[string]any{"vars": map[string]any{
					"{http.request.tls.client.fingerprint}": r.MTLSRevokedFingerprints,
				}}},
				"handle": []any{map[string]any{
					"handler":     "static_response",
					"status_code": 403,
					"headers":     map[string]any{"Cache-Control": []string{"no-store"}},
					"body":        "Client certificate revoked.\n",
				}},
			}},
		})
	}
	// HPG-SEC-005: the panel self-route is reached over the trusted docker
	// bridge, so nothing downstream re-checks who the caller claims to be -
	// an inbound True-Client-IP/X-Real-IP would otherwise ride straight
	// through to the panel's rate limiter and audit log. Drop both, then
	// stamp X-Real-IP with Caddy's own client_ip so the panel always sees
	// the address Caddy itself resolved, not one the client asserted.
	if r.IsPanelSelfRoute {
		handlers = append(handlers, map[string]any{
			"handler": "headers",
			"request": map[string]any{
				"delete": []string{"True-Client-IP", "X-Real-IP"},
				"set":    map[string]any{"X-Real-IP": []string{"{http.vars.client_ip}"}},
			},
		})
	}
	// CIDR block list fires before geo check so explicit IP bans always apply.
	if cidrH := buildCIDRBlock(r); cidrH != nil {
		handlers = append(handlers, cidrH)
	}
	// Geo blocking (maxmind/caddy-maxmind-geolocation, non-stock). Emitted FIRST
	// so a disallowed country gets 403 before reaching the upstream. Module-gated:
	// without it stock Caddy rejects the unknown matcher and the node goes offline.
	if geoH := buildGeoBlock(r); geoH != nil {
		handlers = append(handlers, geoH)
	}
	// WAF (corazawaf/coraza-caddy, non-stock). Runs first so a malicious
	// request is rejected before any other handler. Module-gated; without it
	// stock Caddy rejects the unknown handler and the node goes offline.
	// Detection-only by default; blocking only when the operator opts in.
	if r.WAFEnabled && r.WAFModuleAvailable {
		engine := "DetectionOnly"
		if r.WAFBlocking {
			engine = "On"
		}
		var sb strings.Builder
		sb.WriteString("Include @coraza.conf-recommended\nInclude @crs-setup.conf.example\n")
		sb.WriteString("Include @owasp_crs/*.conf\n")
		// Custom directives must come AFTER the CRS include: SecRuleRemoveById
		// only matches rules already parsed, so emitting them earlier is a no-op.
		// Structural screen at emission: a stored line Coraza cannot parse
		// would fail /load for every tenant sharing this node.
		if extra, _ := SanitizeWAFDirectives(r.WAFDirectives); extra != "" {
			sb.WriteString(extra)
			sb.WriteString("\n")
		}
		sb.WriteString("SecRuleEngine ")
		sb.WriteString(engine)
		// Emit a Coraza NDJSON audit log so the node-agent can ship rule matches
		// to the panel (waf_events). Without these, detection fires but produces
		// no consumable output. RelevantOnly = only transactions that matched a
		// rule; Serial + JSON = one JSON object per line at WAFAuditLogFilePath.
		sb.WriteString("\nSecAuditEngine RelevantOnly")
		// Parts ABDFHZ: audit header, request headers, response headers, the
		// trailer (matched-rule messages the agent parses) and boundaries -
		// deliberately NO request/response bodies (C/E/I), which would bloat a
		// single JSON line and risk stalling the agent's bounded tailer.
		sb.WriteString("\nSecAuditLogParts ABDFHZ")
		sb.WriteString("\nSecAuditLogType Serial")
		sb.WriteString("\nSecAuditLogFormat JSON")
		sb.WriteString("\nSecAuditLog ")
		sb.WriteString(WAFAuditLogFilePath)
		wafHandler := map[string]any{
			"handler":        "waf",
			"load_owasp_crs": true,
			"directives":     sb.String(),
		}
		// No header-based upgrade bypass: those headers are client-forgeable.
		// coraza-caddy >= 2.6.1 passes Hijack through, so WebSockets work inspected.
		handlers = append(handlers, wafHandler)
	}
	// Inbound bearer gate for External upstream routes. This route egresses to
	// the public internet from the node's clean IP and the data-plane request
	// is NOT covered by the panel's APIKeyAuth/CSRF, so the node itself returns
	// 403 unless the caller presents the exact bearer. First in the chain so it
	// short-circuits before anything else.
	if r.External && r.ProxySecret != "" {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"not": []any{map[string]any{
							"header": map[string]any{
								"Authorization": []string{"Bearer " + r.ProxySecret},
							},
						}},
					}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 403,
						"body":        "forbidden\n",
					}},
				},
			},
		})
	}
	if early := buildEarlyLocationSubroute(r); early != nil {
		handlers = append(handlers, early)
	}
	// First-class rate_limit handler (mholt/caddy-ratelimit). Must run before
	// the cache handler below: a cache hit short-circuits the chain, so a
	// rate_limit emitted after it would never see repeat requests.
	if r.RateLimitEnabled && r.RateLimitModuleAvailable {
		window := r.RateLimitWindow
		if !ValidRateWindow(window) {
			window = "1m"
		}
		maxEvents := r.RateLimitMaxEvents
		if maxEvents <= 0 {
			maxEvents = 100
		}
		// client_ip, not remote.host: behind a trusted proxy (Cloudflare) every
		// visitor shares the edge IP and would share one bucket. Falls back to
		// the peer address when no trusted_proxies is configured.
		key := firstNonEmpty(r.RateLimitKey, "{http.vars.client_ip}")
		handlers = append(handlers, map[string]any{
			"handler": "rate_limit",
			"rate_limits": map[string]any{
				"route_" + r.ID: map[string]any{
					"key":        key,
					"window":     window,
					"max_events": maxEvents,
				},
			},
		})
	}
	// Cache: real origin cache via the Souin cache-handler module that the
	// custom Caddy image (deploy/caddy/Dockerfile, xcaddy build with
	// caddy-cache-handler) embeds. The `cache` handler short-circuits
	// upstream on cache hits and stores misses for `ttl` seconds. We also
	// emit a matching Cache-Control response header so downstream CDNs +
	// browsers cache the same response without re-hitting Caddy.
	//
	// Redirect routes are not cached: their handler already short-circuits
	// at the edge and caching a 308 is generally pointless and footguny.
	if r.CacheEnabled && r.Kind != "redirect" && !r.MaintenanceMode {
		handlers = append(handlers, buildCacheHandlers(r)...)
	} else if r.Kind != "redirect" && (RouteAuthGated(r) || routeAudienceRestricted(r)) {
		// Caching off still leaves the upstream free to send Cache-Control:
		// public, which a CDN would replay to a caller our ACL would deny.
		handlers = append(handlers, cacheControlHandler("private, no-store"))
	}
	// Response compression: stock Caddy `encode` (gzip+zstd), no module gate.
	// Emitted after the cache block so a cache hit is compressed on the way
	// out; already-compressed upstreams are skipped by Caddy (Content-Encoding
	// check). Skip for redirect (no body) and when the operator opted out.
	if !r.CompressDisabled && r.Kind != "redirect" {
		handlers = append(handlers, map[string]any{
			"handler": "encode",
			"encodings": map[string]any{
				"zstd": map[string]any{},
				"gzip": map[string]any{},
			},
			"prefer":         []string{"zstd", "gzip"},
			"minimum_length": 1024,
		})
	}
	// Custom handler chain (admin-supplied JSON array). Prepended before
	// `primary` so request-shaping logic (rate_limit, request_body, encode)
	// runs on the inbound side. A chain that fails validation never gets here:
	// the route was already quarantined at the top of BuildRoute.
	if strings.TrimSpace(r.CustomHandlers) != "" {
		if safe, err := SanitizeCustomHandlers(r.CustomHandlers); err == nil && safe != "" {
			var extra []any
			if json.Unmarshal([]byte(safe), &extra) == nil {
				handlers = append(handlers, extra...)
			}
		}
	}

	// WebSocket gate: Caddy v2 passes WS by default. When operator
	// disables WS for this route, prepend a matcher on the Upgrade
	// header that short-circuits to 426 Upgrade Required so the
	// request never reaches the upstream. Skip for non-proxy kinds.
	if !r.WebSocket && r.Kind != "redirect" {
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"header": map[string]any{"Connection": []string{"*Upgrade*"}},
					}},
					"handle": []any{map[string]any{
						"handler":     "static_response",
						"status_code": 426,
						"headers": map[string]any{
							"Upgrade":    []string{"HTTP/2.0"},
							"Connection": []string{"Upgrade"},
						},
						"body": "WebSocket connections are disabled on this route.\n",
					}},
					"terminal": true,
				},
			},
		})
	}

	// mTLS RBAC: path-based role check via panel internal endpoint.
	// Fires after geo/WAF/CIDR, before SSO/basic-auth so role access
	// is enforced even when those auth layers are not configured.
	if rbacH := buildMTLSRBAC(r); rbacH != nil {
		handlers = append(handlers, rbacH)
	}

	// SSO forward-auth gate: Authentik / Authelia / any provider that
	// answers /auth/caddy with 2xx for authorized users + sets headers.
	//
	// Caddy's `forward_auth` Caddyfile directive expands into a subroute
	// of [rewrite, reverse_proxy] - `rewrite` is NOT a field on
	// reverse_proxy, putting it there makes Caddy reject /load with
	// "loading module 'subroute': provision …". The outpost passthrough
	// is also a subroute so /outpost.goauthentik.io/* never hits the
	// auth gate (the user needs the IdP UI to log in).
	if r.SSOProviderURL != "" {
		dial := dialFromURL(r.SSOProviderURL)
		useTLS := isHTTPSProvider(r.SSOProviderURL)
		// SNI must match the cert presented by the IdP, so it follows the
		// dial hostname - NOT the preserved Host header (which is the
		// protected app's domain).
		sniHost := dial
		if i := strings.LastIndex(sniHost, ":"); i >= 0 {
			sniHost = sniHost[:i]
		}

		// One definition of the SSO dial target, shared with the emission-time
		// screener so the two can never disagree about what is dialed.
		dialHost := dial
		if h, p, ok := SSODialTarget(r); ok {
			// JoinHostPort brackets IPv6 literals; bare concat breaks them.
			dialHost = net.JoinHostPort(h, itoa(p))
		}
		mkRP := func(extra map[string]any) map[string]any {
			rp := map[string]any{
				"handler":   "reverse_proxy",
				"upstreams": []any{map[string]any{"dial": dialHost}},
			}
			if useTLS {
				rp["transport"] = map[string]any{
					"protocol": "http",
					"tls":      map[string]any{"server_name": sniHost},
				}
			}
			for k, v := range extra {
				rp[k] = v
			}
			return rp
		}

		// Authentik routes incoming outpost requests to a Provider by the
		// Host header (matching the Provider's External Host). When Caddy
		// proxies to https://sso.example.com, the default rewrite changes Host to
		// "sso.example.com" → no Provider matches → IdP returns a 404 page.
		// Preserving the original Host is mandatory for both subroutes.
		// The IdP is a tenant-configured target like any backend, so it gets
		// the same credential strip: the portal cookie and an External gate
		// bearer stay on the node, the IdP's own cookies go through.
		ssoRequest := func(set map[string]any, del ...string) map[string]any {
			req := upstreamRequestHeaders(r)
			req["set"] = set
			if d, _ := req["delete"].([]string); len(d) > 0 || len(del) > 0 {
				req["delete"] = append(append([]string{}, d...), del...)
			}
			return map[string]any{"request": req}
		}
		hostPreserve := ssoRequest(map[string]any{
			"Host": []string{"{http.request.host}"},
		})

		// (1) Outpost passthrough - let the IdP serve /outpost.goauthentik.io/*
		// (login page, callback, assets) directly without any auth gate.
		handlers = append(handlers, map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"path": []string{"/outpost.goauthentik.io/*"},
					}},
					"handle":   []any{mkRP(map[string]any{"headers": hostPreserve})},
					"terminal": true,
				},
			},
		})

		// (2) Forward-auth: rewrite + reverse_proxy as TWO handlers inside
		// one subroute. On 2xx the auth response is dropped (handle_response
		// matches), the routes inside handle_response set the upstream
		// request headers from the auth response, and the parent subroute
		// continues to the next handler (the actual backend proxy).
		hr := map[string]any{
			"match": map[string]any{"status_code": []int{2}},
		}
		h, strip := ssoCopyHeadersHandle(r.SSOCopyHeaders)
		if h != nil {
			hr["routes"] = []any{
				map[string]any{"handle": h},
			}
		}
		// hrHandlers starts with the success handler (2xx = continue to backend).
		// In strict mode, add a 3xx handler: IdP redirect = not authenticated = 401.
		hrHandlers := []any{hr}
		if r.SSOStrictMode {
			hrHandlers = append(hrHandlers, map[string]any{
				"match": map[string]any{"status_code": []int{3}},
				"routes": []any{
					map[string]any{
						"handle": []any{
							map[string]any{
								"handler":     "static_response",
								"status_code": 401,
								"headers":     map[string]any{"Content-Type": []string{"application/json"}},
								"body":        `{"error":"unauthorized"}`,
							},
						},
					},
				},
			})
		}
		// X-Forwarded-Uri MUST be the ORIGINAL request URI, not the
		// rewritten /outpost.goauthentik.io/auth/caddy. Authentik reads
		// that header to know where to redirect the user after login -
		// {http.request.uri} would evaluate to the rewritten URI (auth
		// runs after rewrite) and send the user to /auth/caddy on the
		// protected domain, which the backend treats as a 404.
		// request_buffers keeps the body alive across the auth subrequest;
		// without it the backend reads EOF (classic forward_auth + POST 502
		// on Proxmox /api2/extjs/...). Bounded, not -1: this runs pre-auth.
		fwd := mkRP(map[string]any{
			"request_buffers": authRequestBodyMaxBytes,
			// Content-Length is dropped on the auth subrequest - the IdP
			// doesn't need the body. Caddy still streams the raw body bytes;
			// this header strip prevents the IdP from blocking on an
			// unexpected payload size.
			"headers": ssoRequest(map[string]any{
				"Host":               []string{"{http.request.host}"},
				"X-Forwarded-Method": []string{"{http.request.method}"},
				"X-Forwarded-Uri":    []string{"{http.request.orig_uri}"},
				"X-Forwarded-Host":   []string{"{http.request.host}"},
				"X-Forwarded-Proto":  []string{"{http.request.scheme}"},
				"X-Real-IP":          []string{"{http.vars.client_ip}"},
			}, "Content-Length"),
			"handle_response": hrHandlers,
		})
		// Forward-auth ONLY runs on safe methods (GET, HEAD). Caddy's
		// reverse_proxy consumes the request body when it sends the auth
		// subrequest - even with request_buffers + handle_response, the
		// body of a POST/PUT/PATCH/DELETE often arrives empty at the
		// backend (symptom: 502 from Proxmox /api2/extjs/... POSTs).
		//
		// Skipping mutations is safe: the user already proved a valid
		// Authentik session on the initial GET (which DID trigger the
		// auth gate). The session cookie travels with every subsequent
		// request, and the backend application has its own auth layer
		// on top - Proxmox uses its CSRFPreventionToken + auth ticket,
		// Authelia-protected apps typically share the session cookie,
		// etc.
		// Forward-auth matcher (permissive/document-only mode): GET/HEAD only,
		// AND skip common static asset extensions / asset path trees.
		//
		// Hard SPA refresh fires dozens of parallel JS/CSS/font requests;
		// each one going through Authentik queues up and the IdP's auth
		// endpoint serialises behind its own DB calls → tail-latency blows
		// past Caddy's read timeout → 504.
		//
		// HPG-SEC-003: this mode used to also exclude requests by
		// Sec-Fetch-Dest (to spare XHR/fetch from the redirect-under-CORS
		// problem), but that header is entirely client-supplied - a GET to
		// a sensitive document just had to claim an excluded value to skip
		// the auth gate. Never base an auth decision on it. The path-based
		// asset exclusion stays (it only widens what's cacheable-looking,
		// not what a specific request claims to be) but SPA XHR/fetch calls
		// to their own backend API are gated like any other request now;
		// use SSOPaths/SSOHosts to scope the gate away from an API path if
		// that breaks a specific app, or Strict mode's all-methods 401 JSON
		// which browsers don't try to redirect-follow.
		ssoMatch := map[string]any{
			"method": []string{"GET", "HEAD"},
			"not": []any{
				map[string]any{
					"path": []string{
						"*.js", "*.css", "*.map",
						"*.png", "*.jpg", "*.jpeg", "*.gif", "*.svg", "*.ico", "*.webp", "*.avif",
						"*.woff", "*.woff2", "*.ttf", "*.eot", "*.otf",
						"*.mp4", "*.webm", "*.mp3", "*.wav",
						"/pve2/*", "/static/*", "/assets/*", "/_next/static/*",
					},
				},
			},
		}
		// Per-route SSO scope: narrow the gate to specific paths and/or
		// hosts. Both filters AND with the static/XHR negation above.
		if len(r.SSOPaths) > 0 {
			ssoMatch["path"] = literalPathMatchers(r.SSOPaths)
		}
		// An invalid stored scope must leave all hosts gated.
		if hosts, ok := NormalizeHostMatchers(r.SSOHosts); ok && len(hosts) > 0 {
			ssoMatch["host"] = hosts
		}
		// In strict mode: gate all methods with no path exclusions.
		// In permissive/document-only mode: gate only GET/HEAD page loads
		// (ssoMatch restrictions apply) - POST/PUT/PATCH/DELETE reach the
		// origin unauthenticated, so this mode is for browser apps with
		// their own API auth layer, never for APIs with none of their own.
		// Default mode only: restrict the auth gate to document-load GET/HEAD.
		// Strict mode (no matcher) catches everything after the outpost passthrough.
		var ssoMatchers []any
		if !r.SSOStrictMode {
			ssoMatchers = []any{ssoMatch}
		}
		// Only the IdP may supply identity headers, even outside the gate's scope.
		if len(strip) > 0 {
			handlers = append(handlers, map[string]any{
				"handler": "headers",
				"request": map[string]any{"delete": strip},
			})
		}
		handlers = append(handlers, forwardAuthGate(fwd, "/outpost.goauthentik.io/auth/caddy", ssoMatchers))
	}

	// Built-in forward-auth portal. Same Caddy forward_auth mechanism as the
	// external-SSO block above, but the verifier is the panel itself. Fail
	// closed: when PortalProtect is on but no panel dial is reachable we skip
	// emission rather than serve the route unprotected with a stale config -
	// the route stays gated only if the verifier exists (callers must not set
	// PortalProtect without PortalDial).
	if r.PortalProtect && r.PortalDial != "" {
		handlers = append(handlers, buildPortalForwardAuth(r)...)
	}

	// Basic auth gate: Caddy's authentication handler with http_basic
	// provider. Returns 401 (with WWW-Authenticate) until the browser
	// supplies matching creds. Multi-user list takes precedence over single-user fields.
	if len(r.BasicAuthUsers) > 0 {
		accounts := make([]any, 0, len(r.BasicAuthUsers))
		for _, u := range r.BasicAuthUsers {
			accounts = append(accounts, map[string]any{
				"username": u.Username,
				"password": u.Hash,
			})
		}
		handlers = append(handlers, map[string]any{
			"handler": "authentication",
			"providers": map[string]any{
				"http_basic": map[string]any{
					"accounts": accounts,
					"hash":     map[string]any{"algorithm": "bcrypt"},
				},
			},
		})
	} else if r.BasicAuthUser != "" && r.BasicAuthBcrypt != "" {
		handlers = append(handlers, map[string]any{
			"handler": "authentication",
			"providers": map[string]any{
				"http_basic": map[string]any{
					"accounts": []any{
						map[string]any{
							"username": r.BasicAuthUser,
							"password": r.BasicAuthBcrypt,
						},
					},
					"hash": map[string]any{"algorithm": "bcrypt"},
				},
			},
		})
	}

	// Location rules match the client's path; only the fallback to the
	// external origin gets the rewrite.
	rewrites := pathRewriteHandlers(r)
	if len(r.LocationRules) > 0 && r.Kind != "redirect" {
		primary = buildLocationSubroute(r, primary, rewrites)
		rewrites = nil
	}
	handlers = append(handlers, rewrites...)
	handlers = append(handlers, primary)

	// Access list. Three modes:
	//   open       block_all=0, Deny=[]            -> everyone in
	//   blacklist  block_all=0, Deny=[X]           -> X out, rest in
	//   whitelist  block_all=1 (Allow=[Y], Deny=[Z]) -> Y minus Z in
	// Deny always evaluates first so a bad IP listed in Allow still 403s.
	// Empty config skips emission to keep open routes cheap.
	wantACL := r.AccessBlockAll || len(r.AccessAllow) > 0 || len(r.AccessDeny) > 0
	if wantACL {
		deny403 := map[string]any{
			"handler":     "static_response",
			"status_code": 403,
			"body":        "Forbidden\n",
		}
		var acl []any
		if len(r.AccessDeny) > 0 {
			acl = append(acl, map[string]any{
				"match": []any{map[string]any{
					"client_ip": map[string]any{"ranges": r.AccessDeny},
				}},
				"handle":   []any{deny403},
				"terminal": true,
			})
		}
		if r.AccessBlockAll {
			if len(r.AccessAllow) > 0 {
				acl = append(acl, map[string]any{
					"match": []any{map[string]any{
						"not": []any{map[string]any{
							"client_ip": map[string]any{"ranges": r.AccessAllow},
						}},
					}},
					"handle":   []any{deny403},
					"terminal": true,
				})
			} else {
				// block_all=1 with no Allow list = nobody. Single 403 catch-all.
				acl = append(acl, map[string]any{
					"handle":   []any{deny403},
					"terminal": true,
				})
			}
		}
		// ACL routes run BEFORE the proxy/cache chain via a subroute
		// wrapper so a 403 short-circuits without ever invoking upstream.
		inner := append([]any{}, handlers...)
		handlers = []any{map[string]any{
			"handler": "subroute",
			"routes":  append(acl, map[string]any{"handle": inner, "terminal": true}),
		}}
	}

	if r.MaintenanceMode {
		handlers = maintenanceWrap(r, handlers)
	}

	// Force HTTPS: redirect cleartext traffic on the same host.
	if r.ForceHTTPS {
		handlers = forceHTTPSWrap(handlers, r.Hosts)
	}

	return map[string]any{
		"@id":      "route_" + r.ID,
		"match":    []any{match},
		"handle":   handlers,
		"terminal": true,
	}
}

// credentialledMatch matches a request carrying caller credentials. Such a
// request must never be answered from, or stored into, a shared cache - the
// panel cannot see auth the upstream does itself (cookie session, bearer, API
// key header), so this is enforced on the request, not on Route flags.
func credentialledMatch() []any {
	return []any{
		map[string]any{"header": map[string]any{"Cookie": []string{"*"}}},
		map[string]any{"header": map[string]any{"Authorization": []string{"*"}}},
	}
}

// cacheControlHandler emits a fixed Cache-Control response header.
func cacheControlHandler(value string) map[string]any {
	return map[string]any{
		"handler": "headers",
		"response": map[string]any{
			"set": map[string]any{"Cache-Control": []string{value}},
		},
	}
}

// buildCacheHandlers implements the caching policy: private by default, public
// only on an explicit opt-in, never for a gated, audience-restricted or
// credentialled request. Enumerating known auth gates is not sufficient - a
// plain upstream that authenticates a cookie carries no Route flag at all.
func buildCacheHandlers(r Route) []any {
	ttl := r.CacheTTLSeconds
	if ttl <= 0 {
		ttl = 60
	}
	if RouteAuthGated(r) {
		return []any{cacheControlHandler("private, no-store")}
	}
	scope := "private, max-age=" + itoa(ttl)
	// Audience-restricted routes may still use the node cache (Caddy enforces
	// the ACL before it), but a shared cache downstream cannot - never public.
	sharedPublic := r.CachePublic && !routeAudienceRestricted(r)
	if sharedPublic {
		scope = "public, max-age=" + itoa(ttl)
	}
	fresh := []any{}
	// The node cache is shared between callers, so it may only hold content
	// declared public. Bypassing on Cookie/Authorization is not enough: an
	// upstream can authenticate X-API-Key or any header we cannot enumerate.
	if r.CacheModuleAvailable && r.CachePublic {
		ttlStr := itoa(ttl) + "s"
		cacheH := map[string]any{"handler": "cache", "ttl": ttlStr, "stale": ttlStr}
		// Credential headers stay in the key even when an operator sets
		// CacheVary, so a vary list can never widen an entry's audience.
		keyHeaders := append(append([]string{}, r.CacheVary...), "Cookie", "Authorization")
		cacheH["key"] = map[string]any{"headers": keyHeaders}
		fresh = append(fresh, cacheH)
	}
	// Keyed to the emitted scope, not to CachePublic: a route that stays
	// `private` is never CDN-stored, so stripping its cookie would only break
	// logins. Independent of the cache module - a stock node still says public.
	if sharedPublic {
		fresh = append(fresh, map[string]any{
			"handler": "headers",
			"response": map[string]any{
				"deferred": true,
				"delete":   []string{"Set-Cookie"},
			},
		})
	}
	fresh = append(fresh, cacheControlHandler(scope))
	return []any{map[string]any{
		"handler": "subroute",
		"routes": []any{
			map[string]any{
				"match":  []any{map[string]any{"not": credentialledMatch()}},
				"handle": fresh,
			},
			map[string]any{
				"match":  credentialledMatch(),
				"handle": []any{cacheControlHandler("private, no-store")},
			},
		},
	}}
}

// RouteAuthGated reports whether the route carries a per-caller credential
// check. Such responses must never enter a cache (local or downstream): the
// cache handler runs before every gate listed here.
func RouteAuthGated(r Route) bool {
	return r.SSOProviderURL != "" ||
		r.BasicAuthUser != "" || len(r.BasicAuthUsers) > 0 ||
		len(r.MTLSPathRules) > 0 ||
		r.PortalProtect ||
		r.RequireClientCert ||
		(r.External && r.ProxySecret != "") ||
		r.MTLSDenyOnMisconfig || r.PortalDenyOnMisconfig ||
		customHandlersAuth(r.CustomHandlers)
}

// cacheSafeCustomHandlers are the only admin-supplied handlers known not to
// gate a response. Anything else - including a handler we simply don't know -
// must suppress caching, because CustomHandlers runs AFTER the cache handler.
var cacheSafeCustomHandlers = map[string]bool{
	"headers": true, "encode": true,
	"rewrite": true, "vars": true, "request_body": true,
}

// customHandlersAuth reports whether a custom chain might gate the response.
// Allow-list, not deny-list: an unrecognised or nested handler counts as
// gating, so an auth handler we failed to anticipate cannot be cached past.
func customHandlersAuth(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	var hs []map[string]any
	if err := json.Unmarshal([]byte(raw), &hs); err != nil {
		return true // unparsable: assume the worst, don't cache
	}
	for _, h := range hs {
		name, _ := h["handler"].(string)
		if !cacheSafeCustomHandlers[name] {
			return true
		}
		// A safe-named handler carrying nested routes can still hide a gate.
		if handlerHasNested(h) {
			return true
		}
	}
	return false
}

// handlerHasNested reports whether a handler embeds further routes/handlers,
// which this allow-list does not attempt to walk.
func handlerHasNested(h map[string]any) bool {
	for _, k := range []string{"routes", "handle", "handler_chain", "error_routes"} {
		if _, ok := h[k]; ok {
			return true
		}
	}
	return false
}

// routeAudienceRestricted: the route is limited to an IP or country audience.
// Not authentication, but still not "public" for a shared cache.
func routeAudienceRestricted(r Route) bool {
	// A blacklist counts too: a downstream cache primed by an allowed client
	// would serve a denied IP without ever reaching Caddy's ACL.
	if r.AccessBlockAll || len(r.AccessDeny) > 0 || strings.TrimSpace(r.GeoBlockCIDRs) != "" {
		return true
	}
	mode := strings.ToLower(strings.TrimSpace(r.GeoMode))
	return mode == "allow" || mode == "deny"
}

// WAFUnenforceable: a blocking-mode WAF route on a node without Coraza. Only
// that route is quarantined; detection-only routes lose nothing and serve.
func WAFUnenforceable(r Route) bool {
	return r.WAFEnabled && r.WAFBlocking && !r.WAFModuleAvailable && !r.WAFFailOpen
}

// misconfigDenyHandler is the fail-closed response for a route whose enabled
// auth gate could not be emitted. 503 (not 403) so it reads as "server side
// broken", and no-store so nothing caches the denial.
func misconfigDenyHandler(r Route) map[string]any {
	reason := "client certificate enforcement is unavailable"
	if WAFUnenforceable(r) && !r.MTLSDenyOnMisconfig && !r.PortalDenyOnMisconfig && !r.PortalProtect {
		reason = "the web application firewall is unavailable"
	}
	if r.PortalDenyOnMisconfig || r.PortalProtect {
		reason = "access portal verifier is unavailable"
		if r.PortalNoGrants {
			reason = "access portal protection is on but nobody has been granted access"
		}
	}
	return map[string]any{
		"handler":     "static_response",
		"status_code": 503,
		"headers": map[string]any{
			"Content-Type":  []string{"text/plain; charset=utf-8"},
			"Cache-Control": []string{"no-store"},
			"Retry-After":   []string{"60"},
		},
		"body": "Service unavailable: " + reason + ".\n",
	}
}

// CustomHandlerQuarantine returns why a route's stored custom handler chain
// cannot be emitted, or "" when it is fine. Callers push this into the audit
// log: the operator otherwise only sees a 503 with no cause.
func CustomHandlerQuarantine(r Route) string {
	if strings.TrimSpace(r.CustomHandlers) == "" {
		return ""
	}
	if _, err := SanitizeCustomHandlers(r.CustomHandlers); err != nil {
		return err.Error()
	}
	return ""
}

// quarantineDenyHandler is the terminal response for a quarantined route. The
// reason stays out of the body (it echoes stored config to the internet); the
// header names the cause so an operator curling the domain knows why.
func quarantineDenyHandler(kind string) map[string]any {
	return map[string]any{
		"handler":     "static_response",
		"status_code": 503,
		"headers": map[string]any{
			"Content-Type":     []string{"text/plain; charset=utf-8"},
			"Cache-Control":    []string{"no-store"},
			"Retry-After":      []string{"60"},
			"X-Hpg-Quarantine": []string{kind},
		},
		"body": "Service unavailable: this route is quarantined because its stored configuration failed validation. A platform administrator must review it.\n",
	}
}

// maintenanceWrap serves the maintenance page to everyone outside
// MaintenanceAllow. Allow-listed clients run the route's regular chain, so the
// exemption skips only the 503 page: auth gates, ACLs, geo and the screened
// backend dial all still apply, and a redirect route still only redirects.
func maintenanceWrap(r Route, inner []any) []any {
	msg := r.MaintenanceMessage
	if msg == "" {
		msg = "We are performing scheduled maintenance. Please check back shortly."
	}
	page := map[string]any{
		"handler":     "static_response",
		"status_code": 503,
		"headers": map[string]any{
			"Content-Type":  []string{"text/html; charset=utf-8"},
			"Retry-After":   []string{"60"},
			"Cache-Control": []string{"no-store"},
		},
		"body": routeMaintenanceBody(r, msg),
	}
	if len(r.MaintenanceAllow) == 0 {
		return []any{page}
	}
	return []any{map[string]any{
		"handler": "subroute",
		"routes": []any{
			map[string]any{
				"match": []any{map[string]any{
					"client_ip": map[string]any{"ranges": r.MaintenanceAllow},
				}},
				"handle":   inner,
				"terminal": true,
			},
			map[string]any{"handle": []any{page}, "terminal": true},
		},
	}}
}

// forceHTTPSWrap returns a single-element subroute that 308s cleartext
// requests to https:// and otherwise delegates to the supplied handler
// chain. Shared between proxy/redirect/maintenance paths so the upgrade
// behaves identically regardless of Kind.
func forceHTTPSWrap(inner []any, hosts []string) []any {
	innerCopy := append([]any{}, inner...)
	return []any{
		map[string]any{
			"handler": "subroute",
			"routes": []any{
				map[string]any{
					"match": []any{map[string]any{
						"protocol": "http",
						"host":     hosts,
					}},
					"handle": []any{
						map[string]any{
							"handler":     "static_response",
							"status_code": 308,
							"headers": map[string]any{
								"Location": []string{"https://{http.request.host}{http.request.uri}"},
							},
						},
					},
				},
				map[string]any{
					"handle":   innerCopy,
					"terminal": true,
				},
			},
		},
	}
}

// htmlEscape is a tiny escaper for the maintenance page body - operator
// supplies a free-text message, we splice it inside <p>…</p>. Don't pull
// html/template just for one substitution.
func htmlEscape(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			out = append(out, []byte("&amp;")...)
		case '<':
			out = append(out, []byte("&lt;")...)
		case '>':
			out = append(out, []byte("&gt;")...)
		case '"':
			out = append(out, []byte("&quot;")...)
		case '\'':
			out = append(out, []byte("&#39;")...)
		// Braces become entities: the result lands in a static_response body,
		// which Caddy runs through its replacer, and a literal {env.*} or
		// {file.*} there would be expanded on the node. Browsers render the
		// entities as the same characters.
		case '{':
			out = append(out, []byte("&#123;")...)
		case '}':
			out = append(out, []byte("&#125;")...)
		default:
			out = append(out, s[i])
		}
	}
	return string(out)
}

// dial builds a host:port string for Caddy's upstream dial field.
// net.JoinHostPort brackets bare IPv6 literals so Caddy can parse them.
func dial(ip string, port int) string {
	return net.JoinHostPort(ip, itoa(port))
}

// firstNonEmpty returns the first non-empty string, or "".
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// dialFromURL extracts host:port from a URL string like
// "http://outpost.company:9000" → "outpost.company:9000". Falls back to
// the raw input when parsing fails so a stray hostname still produces
// something dial-able instead of an empty string.
//
// Default port depends on scheme: https → 443, otherwise 9000 (Authentik
// embedded outpost). Without scheme + port → 9000 (legacy behaviour).
func dialFromURL(raw string) string {
	s := strings.TrimSpace(raw)
	scheme := ""
	for _, prefix := range []string{"https://", "http://"} {
		if strings.HasPrefix(s, prefix) {
			scheme = strings.TrimSuffix(prefix, "://")
			s = s[len(prefix):]
			break
		}
	}
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return raw
	}
	if !strings.Contains(s, ":") {
		if scheme == "https" {
			s += ":443"
		} else {
			s += ":9000"
		}
	}
	return s
}

// SSODialTarget returns the host and port the SSO subroutes dial (forward-auth
// subrequest and the unauthenticated outpost passthrough alike). ok is false
// when the stored URL yields no dialable host:port - callers must refuse to
// emit such a route rather than dial something they never screened.
func SSODialTarget(r Route) (host string, port int, ok bool) {
	if strings.TrimSpace(r.SSOProviderURL) == "" {
		return "", 0, false
	}
	h, p, err := net.SplitHostPort(dialFromURL(r.SSOProviderURL))
	if err != nil || strings.TrimSpace(h) == "" {
		return "", 0, false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n <= 0 || n > 65535 {
		return "", 0, false
	}
	// SSO via tunnel: the bound peer replaces the URL host (no DNS needed),
	// the port still comes from the URL.
	if r.SSOResolver != "" {
		h = r.SSOResolver
	}
	return h, n, true
}

// ValidUpstreamHeaderName keeps the forwarded client chain under Caddy's control.
func ValidUpstreamHeaderName(s string) bool {
	return ValidHeaderName(s) && !strings.EqualFold(s, "X-Forwarded-For")
}

// ValidHeaderName requires a field-name token without Caddy delete wildcards.
func ValidHeaderName(s string) bool {
	if s == "" || strings.HasPrefix(s, "*") || strings.HasSuffix(s, "*") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// isHTTPSProvider returns true when the SSO URL starts with https://.
// Used to gate the transport.tls block on forward_auth + outpost subroute
// reverse_proxy emissions - without it Caddy speaks plain HTTP to port
// 443 and the outpost rejects the request.
func isHTTPSProvider(raw string) bool {
	return strings.HasPrefix(strings.TrimSpace(raw), "https://")
}

func buildEarlyLocationSubroute(r Route) map[string]any {
	if r.Kind == "redirect" {
		return nil
	}
	routes := make([]any, 0, len(r.LocationRules))
	for _, rule := range r.LocationRules {
		switch rule.Action {
		case "block", "redirect":
		default:
			continue
		}
		entry, ok := buildLocationRuleRoute(rule, nil)
		if ok {
			routes = append(routes, entry)
		}
	}
	if len(routes) == 0 {
		return nil
	}
	return map[string]any{"handler": "subroute", "routes": routes}
}

func buildLocationSubroute(r Route, defaultPrimary map[string]any, fallbackPre []any) map[string]any {
	routes := make([]any, 0, len(r.LocationRules)+1)
	for _, rule := range r.LocationRules {
		switch rule.Action {
		case "proxy", "rewrite", "":
		default:
			continue
		}
		entry, ok := buildLocationRuleRoute(rule, defaultPrimary)
		if ok {
			// A location backend is an application upstream like the primary.
			if rp, _ := entry["handle"].([]any)[0].(map[string]any); rp["handler"] == "reverse_proxy" {
				if req := upstreamRequestHeaders(r); len(req) > 0 {
					rp["headers"] = map[string]any{"request": req}
				}
			}
			routes = append(routes, entry)
		}
	}
	if len(routes) == 0 && len(fallbackPre) == 0 {
		return defaultPrimary
	}
	routes = append(routes, map[string]any{
		"handle":   append(append([]any{}, fallbackPre...), defaultPrimary),
		"terminal": true,
	})
	return map[string]any{
		"handler": "subroute",
		"routes":  routes,
	}
}

func buildLocationRuleRoute(rule LocationRule, defaultPrimary map[string]any) (map[string]any, bool) {
	paths := locationPathMatchers(pathBraceEscaper.Replace(rule.Path))
	if len(paths) == 0 {
		return nil, false
	}
	entry := map[string]any{
		"match": []any{map[string]any{"path": paths}},
	}
	switch rule.Action {
	case "block":
		entry["handle"] = []any{map[string]any{
			"handler":     "static_response",
			"status_code": 403,
			"body":        "Forbidden\n",
		}}
	case "redirect":
		if strings.TrimSpace(rule.RedirectURL) == "" || ScreenTenantTemplate(rule.RedirectURL) != nil {
			return nil, false
		}
		code := rule.RedirectCode
		if code == 0 {
			code = 308
		}
		entry["handle"] = []any{map[string]any{
			"handler":     "static_response",
			"status_code": code,
			"headers": map[string]any{
				"Location": []string{rule.RedirectURL},
			},
		}}
	case "rewrite":
		if defaultPrimary == nil || strings.TrimSpace(rule.RewriteURI) == "" {
			return nil, false
		}
		entry["handle"] = []any{
			map[string]any{"handler": "rewrite", "uri": rule.RewriteURI},
			defaultPrimary,
		}
	default:
		if strings.TrimSpace(rule.UpstreamHost) == "" || rule.UpstreamPort <= 0 {
			return nil, false
		}
		transport := map[string]any{
			"protocol":     "http",
			"dial_timeout": "10s",
		}
		if rule.UpstreamScheme == "https" {
			tlsBlock := map[string]any{}
			if rule.PinnedSNI != "" {
				tlsBlock["server_name"] = rule.PinnedSNI
			}
			transport["tls"] = tlsBlock
		}
		entry["handle"] = []any{map[string]any{
			"handler":        "reverse_proxy",
			"flush_interval": -1,
			"upstreams":      []any{map[string]any{"dial": dial(rule.UpstreamHost, rule.UpstreamPort)}},
			"transport":      transport,
		}}
	}
	entry["terminal"] = true
	return entry, true
}

func locationPathMatchers(path string) []string {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if path == "/" || path == "/*" {
		return []string{"/*"}
	}
	if strings.HasSuffix(path, "/*") {
		exact := strings.TrimSuffix(path, "/*")
		if exact == "" {
			return []string{"/*"}
		}
		return []string{exact, path}
	}
	return []string{path}
}

// buildLoadBalancing returns the load_balancing object, or nil when no policy
// is chosen (Caddy then uses its random default). weighted_round_robin is
// downgraded to round_robin when the module isn't guaranteed available so a
// stock node never rejects the /load.
// caddy-maxmind-geolocation module identifiers. DOUBLE-CHECK these field names
// against the actual module before flipping GEOIP_AVAILABLE in prod: matcher name
// "maxmind_geolocation", config keys "db_path" / "allow_countries" /
// "deny_countries". Centralised so a rename is a one-line edit.
const (
	geoMatcherName = "maxmind_geolocation"
	geoFieldDBPath = "db_path"
	geoFieldAllow  = "allow_countries"
	geoFieldDeny   = "deny_countries"
	geoDBPath      = "/data/geoip/GeoLite2-Country.mmdb"
)

func splitCIDRList(s string) ([]string, bool) {
	return storedRanges(strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}))
}

// storedRanges repairs zero-padded masks accepted by older writers. Only
// bypass lists can use the valid subset when a token cannot be recovered.
func storedRanges(tokens []string) ([]string, bool) {
	out := make([]string, 0, len(tokens))
	ok := true
	for _, token := range tokens {
		token = strings.TrimSpace(token)
		if addr, bits, found := strings.Cut(token, "/"); found {
			if len(bits) > 1 && bits[0] == '0' {
				bits = strings.TrimLeft(bits, "0")
				if bits == "" {
					bits = "0"
				}
				token = addr + "/" + bits
			}
			if prefix, err := netip.ParsePrefix(token); err == nil {
				out = append(out, prefix.String())
				continue
			}
		} else if ip, err := netip.ParseAddr(token); err == nil && ip.Zone() == "" {
			out = append(out, ip.String())
			continue
		}
		ok = false
	}
	return out, ok
}

// NormalizeCIDRs leaves an invalid rule intact so repeated builds keep
// quarantining the route until the operator corrects it.
func (r *Route) NormalizeCIDRs() string {
	deny, ok := storedRanges(r.AccessDeny)
	if !ok {
		return "invalid access deny range"
	}
	block, ok := splitCIDRList(r.GeoBlockCIDRs)
	if !ok {
		return "invalid geo block range"
	}
	r.AccessDeny = deny
	r.GeoBlockCIDRs = strings.Join(block, ",")
	if r.AccessBlockAll {
		r.AccessAllow, _ = storedRanges(r.AccessAllow)
	}
	if r.MaintenanceMode {
		r.MaintenanceAllow, _ = storedRanges(r.MaintenanceAllow)
	}
	return ""
}

// geoBlockResponse builds the handler returned to a geo/CIDR-blocked request.
// 444 maps to Caddy's connection abort (Nginx-style "no response"); other codes
// return that status with a reason body that matches the chosen code (the body
// was previously hardcoded to "Forbidden" regardless of the selected code).
func geoBlockResponse(r Route) map[string]any {
	code := r.GeoResponseCode
	if code == 0 {
		code = 403
	}
	action := strings.ToLower(strings.TrimSpace(r.GeoBlockAction))

	// Redirect: send blocked visitors to another URL instead of an error.
	// A target that fails the replacer screen falls through to the plain block
	// below rather than reaching the Location header, which Caddy expands.
	if action == "redirect" && strings.TrimSpace(r.GeoRedirectURL) != "" && ScreenTenantTemplate(r.GeoRedirectURL) == nil {
		return map[string]any{
			"handler":     "static_response",
			"status_code": 302,
			"headers":     map[string]any{"Location": []string{r.GeoRedirectURL}},
		}
	}

	// 444 is not a real HTTP status: drop the connection with no response.
	if code == 444 {
		return map[string]any{"handler": "static_response", "abort": true}
	}

	// Branded HTML page with the client's title/message/logo/background.
	if action == "page" {
		title := strings.TrimSpace(r.GeoBlockTitle)
		if title == "" {
			title = "Access denied"
		}
		msg := strings.TrimSpace(r.GeoBlockMessage)
		if msg == "" {
			msg = "Access from your region is not allowed."
		}
		return map[string]any{
			"handler":     "static_response",
			"status_code": code,
			"headers": map[string]any{
				"Content-Type":  []string{"text/html; charset=utf-8"},
				"Cache-Control": []string{"no-store"},
			},
			"body": renderErrorPage(code, title, msg, r.GeoBlockBranding),
		}
	}

	// Default: plain reason body matching the chosen status code.
	body := http.StatusText(code)
	if body == "" {
		body = "Forbidden"
	}
	return map[string]any{
		"handler":     "static_response",
		"status_code": code,
		"body":        body + "\n",
	}
}

// GeoAllowCIDRs: IPs/CIDRs added as a NOT client_ip condition, bypassing the block.
// GeoFailClosed: when the module or country DB is unavailable, block everything
// but the allow-list instead of serving the route unfiltered.
func buildGeoBlock(r Route) map[string]any {
	mode := strings.ToLower(strings.TrimSpace(r.GeoMode))
	if mode != "allow" && mode != "deny" {
		return nil
	}

	denyResp := geoBlockResponse(r)

	// Collect country codes; expand any selected continent to its member ISO
	// codes (the maxmind module matches only on country, so continents are
	// resolved panel-side - emitting *_continents keys would reject /load).
	seen := make(map[string]struct{})
	var countries []string
	addCountry := func(c string) {
		if c = strings.ToUpper(strings.TrimSpace(c)); c == "" {
			return
		}
		if _, dup := seen[c]; dup {
			return
		}
		seen[c] = struct{}{}
		countries = append(countries, c)
	}
	for _, c := range strings.Split(r.GeoCountries, ",") {
		addCountry(c)
	}
	for _, cont := range strings.Split(r.GeoContinents, ",") {
		cont = strings.ToUpper(strings.TrimSpace(cont))
		for _, c := range geoip.CountriesInContinent(cont) {
			addCountry(c)
		}
	}
	if len(countries) == 0 {
		return nil
	}

	// Parse CIDR allow-list; matching IPs skip the country block.
	allowRanges, _ := splitCIDRList(r.GeoAllowCIDRs)

	if !r.GeoModuleAvailable {
		if !r.GeoFailClosed {
			return nil
		}
		// Stock client_ip only: the maxmind matcher is exactly what is missing.
		deny := map[string]any{"handle": []any{denyResp}, "terminal": true}
		if len(allowRanges) > 0 {
			deny["match"] = []any{map[string]any{
				"not": []any{map[string]any{"client_ip": map[string]any{"ranges": allowRanges}}},
			}}
		}
		return map[string]any{"handler": "subroute", "routes": []any{deny}}
	}

	// The maxmind matcher returns TRUE when the request is PERMITTED (country
	// not in deny list / in allow list), so the terminal-deny route must fire on
	// NOT(matcher) in BOTH modes. The only per-mode difference is which field is
	// populated. Wrapping deny in `not` as well fixes the previously inverted
	// deny logic (which blocked everyone EXCEPT the listed country).
	geoConf := map[string]any{geoFieldDBPath: geoDBPath}
	if mode == "deny" {
		geoConf[geoFieldDeny] = countries
	} else {
		geoConf[geoFieldAllow] = countries
	}
	match := map[string]any{
		"not": []any{map[string]any{geoMatcherName: geoConf}},
	}

	// Add NOT client_ip condition: IPs in allow-list pass through regardless of
	// country (allowlist overrides the geo block, in both modes).
	if len(allowRanges) > 0 {
		notList, _ := match["not"].([]any)
		notList = append(notList, map[string]any{
			"client_ip": map[string]any{"ranges": allowRanges},
		})
		match["not"] = notList
	}

	// Subroute wrapper: deny short-circuits before any later handler/upstream.
	return map[string]any{
		"handler": "subroute",
		"routes": []any{map[string]any{
			"match":    []any{match},
			"handle":   []any{denyResp},
			"terminal": true,
		}},
	}
}

// buildCIDRBlock returns a subroute that always blocks requests from specific
// IPs/CIDRs, regardless of geo mode. Fires before geo country/continent check.
// client_ip, not remote_ip: behind Cloudflare the peer is the edge, so a ban
// must test the visitor address resolved through trusted_proxies (it equals
// the peer when no trusted proxy is configured).
func buildCIDRBlock(r Route) map[string]any {
	if r.GeoBlockCIDRs == "" {
		return nil
	}
	return map[string]any{
		"handler": "subroute",
		"routes": []any{map[string]any{
			"match": []any{map[string]any{
				"client_ip": map[string]any{"ranges": strings.Split(r.GeoBlockCIDRs, ",")},
			}},
			"handle":   []any{geoBlockResponse(r)},
			"terminal": true,
		}},
	}
}

func ValidRateWindow(window string) bool {
	d, err := time.ParseDuration(window)
	return err == nil && d > 0
}

func ValidHealthURI(uri string) bool {
	if !strings.HasPrefix(uri, "/") {
		return false
	}
	_, err := url.Parse(uri)
	return err == nil
}

func ValidLBField(policy, field string) bool {
	return (policy != "header" && policy != "query") || strings.TrimSpace(field) != ""
}

func buildLoadBalancing(r Route) map[string]any {
	policy := r.LBPolicy
	if (policy == "weighted_round_robin" && !r.WeightedLBAvailable) || !ValidLBField(policy, r.LBHeaderField) {
		policy = "round_robin"
	}
	if policy == "" {
		if len(r.Upstreams) < 2 {
			return nil
		}
		// Caddy's own default, named so a pool still gets try_duration.
		policy = "random"
	}
	sel := map[string]any{"policy": policy}
	switch policy {
	case "header":
		sel["field"] = r.LBHeaderField
	case "query":
		sel["key"] = r.LBHeaderField
	case "random_choose":
		// Caddy requires a sample size; 2 is the canonical power-of-two-choices.
		sel["choose"] = 2
	case "cookie":
		if r.LBCookieName != "" {
			sel["name"] = r.LBCookieName
		}
		if r.LBCookieSecret != "" {
			sel["secret"] = r.LBCookieSecret
		}
	}
	if policy == "weighted_round_robin" {
		// Weights map 1:1 positionally to the emitted upstreams array.
		weights := make([]any, 0, len(r.Upstreams)+1)
		if len(r.Upstreams) > 0 {
			for _, u := range r.Upstreams {
				w := u.Weight
				if w <= 0 {
					w = 1
				}
				weights = append(weights, w)
			}
		} else {
			weights = append(weights, 1)
		}
		sel["weights"] = weights
	}
	// Interval=0 means no delay between attempts; bypass the msDur default path.
	tryInterval := "0s"
	if r.LBTryIntervalMs > 0 {
		tryInterval = msDur(r.LBTryIntervalMs, 250)
	}
	return map[string]any{
		"selection_policy": sel,
		"try_duration":     msDur(r.LBTryDurationMs, 5000),
		"try_interval":     tryInterval,
	}
}

// buildHealthChecks returns the health_checks object, or nil when both active
// and passive checks are disabled.
func buildHealthChecks(r Route) map[string]any {
	active := map[string]any{}
	if ValidHealthURI(r.HealthURI) {
		active["uri"] = r.HealthURI
		active["interval"] = secs(r.HealthIntervalSecs, 10)
		active["timeout"] = secs(r.HealthTimeoutSecs, 5)
		if r.HealthExpectStatus > 0 {
			active["expect_status"] = r.HealthExpectStatus
		}
		if r.HealthFails > 0 {
			active["fails"] = r.HealthFails
		}
	}
	passive := map[string]any{}
	if r.HealthPassive {
		// fail_duration must be non-zero or Caddy silently disables ejection.
		passive["fail_duration"] = secs(r.HealthFailDurationSecs, 30)
		if r.HealthMaxFails > 0 {
			passive["max_fails"] = r.HealthMaxFails
		}
		passive["unhealthy_status"] = []any{500, 502, 503, 504}
	} else if len(r.Upstreams) > 1 {
		// Without this, sticky and hash policies keep picking a dead backend.
		// Connection errors only: a 5xx from the app does not eject it.
		passive["fail_duration"] = "10s"
	}
	out := map[string]any{}
	if len(active) > 0 {
		out["active"] = active
	}
	if len(passive) > 0 {
		out["passive"] = passive
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// secs formats N seconds as a Caddy duration string, falling back to def.
func secs(n, def int) string {
	if n <= 0 {
		n = def
	}
	return itoa(n) + "s"
}

// msDur formats N milliseconds as a Caddy duration string, falling back to defMs.
func msDur(n, defMs int) string {
	if n <= 0 {
		n = defMs
	}
	if n%1000 == 0 {
		return itoa(n/1000) + "s"
	}
	return itoa(n) + "ms"
}

// Keep credentials available for the IdP and the application's own auth.
func ssoCopyHeadersHandle(hdrs []string) ([]any, []string) {
	set := map[string]any{}
	strip := make([]string, 0, len(hdrs))
	for _, h := range hdrs {
		k := strings.TrimSpace(h)
		if !ValidHeaderName(k) {
			continue
		}
		set[k] = []string{"{http.reverse_proxy.header." + k + "}"}
		if !strings.EqualFold(k, "Authorization") && !strings.EqualFold(k, "Cookie") {
			strip = append(strip, k)
		}
	}
	if len(set) == 0 {
		return nil, nil
	}
	return []any{
		map[string]any{
			"handler": "headers",
			"request": map[string]any{"set": set},
		},
	}, strip
}

// OverlapsPortalPath checks the literal part of a Caddy prefix matcher.
// Only the host catch-all may cover the portal namespace.
func OverlapsPortalPath(prefix string) bool {
	p := strings.TrimSpace(prefix)
	if p == "" || p == "/" {
		return false
	}
	if decoded, err := url.PathUnescape(p); err == nil {
		p = decoded
	}
	if i := strings.IndexAny(p, "*?[{\\"); i >= 0 {
		p = p[:i]
	}
	trailingSlash := strings.HasSuffix(p, "/")
	p = strings.ToLower(path.Clean(p))
	if trailingSlash && p != "/" {
		p += "/"
	}
	const portal = "/hpg-portal/"
	return strings.HasPrefix(portal, p) || strings.HasPrefix(p, portal)
}

// portalCookieName is the panel's access-portal session cookie
// (handlers.portalCookie).
const portalCookieName = "hpg_portal"

// upstreamRequestHeaders strips the node's own credentials from a request
// crossing into an application backend (primary or location proxy). These
// ops act on the proxied copy only; the auth gates earlier in the chain still
// see the original request.
//   - The portal session cookie authenticates the user on this host.
//     Application backends must never receive it.
//   - An External route's gate bearer authenticates the caller to the node,
//     not to any origin.
func upstreamRequestHeaders(r Route) map[string]any {
	req := map[string]any{}
	if !r.IsPanelSelfRoute {
		// Applied in order to each Cookie value: non-leading pairs first, then
		// a leading one, so adjacent duplicates all go.
		pair := `[ \t]*` + portalCookieName + `[ \t]*=[^;]*`
		req["replace"] = map[string]any{"Cookie": []any{
			map[string]any{"search_regexp": ";" + pair, "replace": ""},
			map[string]any{"search_regexp": "^" + pair + `(?:;[ \t]*|$)`, "replace": ""},
		}}
	}
	if r.External {
		req["delete"] = []string{"Authorization"}
	}
	return req
}

// PortalRouteHeader carries the guarded route's id on portal verify calls.
const PortalRouteHeader = "X-Hpg-Portal-Route"

func portalProxy(r Route, rp map[string]any) map[string]any {
	rp["handler"] = "reverse_proxy"
	rp["upstreams"] = []any{map[string]any{"dial": r.PortalDial}}
	if r.PortalTLS {
		tls := map[string]any{}
		if r.PortalSNI != "" {
			tls["server_name"] = r.PortalSNI
		}
		rp["transport"] = map[string]any{"protocol": "http", "tls": tls}
	}
	return rp
}

// A nested passthrough inherits the application's host matcher. At server
// level the same portal endpoints must be scoped to the protected hosts.
func portalPassthrough(r Route, hosts, redirectHosts []string) map[string]any {
	match := map[string]any{"path": []string{"/hpg-portal/*"}}
	set := map[string]any{
		"Host":             []string{"{http.request.host}"},
		"X-Forwarded-Host": []string{"{http.request.host}"},
	}
	request := map[string]any{"set": set}
	if len(hosts) > 0 {
		match["host"] = hosts
		// The server-level route runs before application header filters.
		request["delete"] = []string{"True-Client-IP", "X-Mtls-Subject"}
		set["X-Real-IP"] = []string{"{http.vars.client_ip}"}
	}
	handlers := []any{portalProxy(r, map[string]any{
		"headers": map[string]any{"request": request},
	})}
	if len(redirectHosts) > 0 {
		handlers = forceHTTPSWrap(handlers, redirectHosts)
	}
	return map[string]any{
		"match":    []any{match},
		"handle":   handlers,
		"terminal": true,
	}
}

func buildPortalForwardAuth(r Route) []any {
	out := make([]any, 0, 3)
	// (1) Passthrough: the panel serves /hpg-portal/* (login form, submit,
	// verify, assets) directly without the auth gate, or the user could never
	// reach the login page.
	out = append(out, map[string]any{
		"handler": "subroute",
		"routes":  []any{portalPassthrough(r, nil, nil)},
	})

	// (2) forward_auth: 2xx continues to the backend; any non-2xx (401/302)
	// is returned to the client so the browser follows the redirect to login.
	hr := map[string]any{"match": map[string]any{"status_code": []int{2}}}
	// The backend may trust these: only the verifier's answer can supply them.
	identity, strip := ssoCopyHeadersHandle([]string{"X-Forwarded-User", "X-Forwarded-Email"})
	hr["routes"] = []any{map[string]any{"handle": identity}}
	// Bounded buffering: preserves the body across the verify subrequest
	// without letting an unauthenticated client buffer unlimited bytes.
	set := map[string]any{
		"Host":               []string{"{http.request.host}"},
		"X-Forwarded-Method": []string{"{http.request.method}"},
		"X-Forwarded-Uri":    []string{"{http.request.orig_uri}"},
		"X-Forwarded-Host":   []string{"{http.request.host}"},
		"X-Forwarded-Proto":  []string{"{http.request.scheme}"},
		"X-Real-IP":          []string{"{http.vars.client_ip}"},
	}
	// Name the route this gate guards: host+path alone can resolve to another
	// route (e.g. a public one on a different node). Always `set`, even when
	// empty, so a client-sent copy never reaches the panel.
	set[PortalRouteHeader] = []string{r.ID}
	fwd := portalProxy(r, map[string]any{
		"request_buffers": authRequestBodyMaxBytes,
		"headers": map[string]any{
			"request": map[string]any{
				"set":    set,
				"delete": []string{"Content-Length"},
			},
		},
		"handle_response": []any{hr},
	})
	// Default: no matcher, so EVERY request is verified. Exceptions exist only
	// where the operator named an explicitly public path (HPG-003).
	var gateMatchers []any
	if len(r.PortalPublicPaths) > 0 {
		gateMatchers = []any{
			// Gate everything except the declared public paths...
			map[string]any{
				"method": []string{"GET", "HEAD"},
				"not":    []any{map[string]any{"path": literalPathMatchers(r.PortalPublicPaths)}},
			},
			// ...and, since matcher sets OR, gate every unsafe method even
			// there: a POST under /assets/* is a handler, not a subresource.
			map[string]any{"not": []any{map[string]any{"method": []string{"GET", "HEAD"}}}},
		}
	}
	out = append(out, map[string]any{
		"handler": "headers",
		"request": map[string]any{"delete": strip},
	}, forwardAuthGate(fwd, "/hpg-portal/verify", gateMatchers))
	return out
}

// forwardAuthGate wraps a verifier reverse_proxy in a subroute. The rewrite to
// the check endpoint lives INSIDE the proxy, so only the auth SUBREQUEST
// becomes a GET; a standalone rewrite handler would also turn the real
// downstream request into a GET and drop its body (HPG-006).
func forwardAuthGate(fwd map[string]any, checkURI string, match []any) map[string]any {
	fwd["rewrite"] = map[string]any{"method": "GET", "uri": checkURI}
	route := map[string]any{"handle": []any{fwd}}
	if len(match) > 0 {
		route["match"] = match
	}
	return map[string]any{"handler": "subroute", "routes": []any{route}}
}

// itoa formats ports, TTLs and counters. Not just ports: a fixed-size buffer
// here once panicked the whole node build on a seven-digit cache TTL.
func itoa(n int) string { return strconv.Itoa(n) }

// authHeaders builds the header set the forward_auth subrequest carries to the
// panel: the client-cert identity (serial + fingerprint; subject is display only) plus, when the control plane issued one, the
// (node, route) check token that proves this config came from the panel.
func authHeaders(r Route, certSubjectPlaceholder string) map[string]any {
	h := map[string]any{
		"X-Mtls-Subject":     []string{certSubjectPlaceholder},
		"X-Mtls-Serial":      []string{"{http.request.tls.client.serial}"},
		"X-Mtls-Fingerprint": []string{"{http.request.tls.client.fingerprint}"},
		"X-Forwarded-Uri":    []string{"{http.request.orig_uri}"},
		"X-Forwarded-Method": []string{"{http.request.method}"},
	}
	if r.RBACToken != "" && r.RBACNodeID > 0 {
		h[security.MTLSRBACHeaderToken] = []string{r.RBACToken}
		h[security.MTLSRBACHeaderNode] = []string{strconv.FormatInt(r.RBACNodeID, 10)}
	}
	return h
}

// buildMTLSRBAC returns a subroute handler that calls the panel's internal
// RBAC endpoint for path-based role checks on mTLS routes. Nil when disabled.
func buildMTLSRBAC(r Route) map[string]any {
	if len(r.MTLSPathRules) == 0 || r.PanelBaseURL == "" {
		return nil
	}
	routeID := strconv.FormatInt(0, 10)
	if id, err := strconv.ParseInt(r.ID, 10, 64); err == nil {
		routeID = strconv.FormatInt(id, 10)
	}
	checkPath := "/internal/mtls-rbac/" + routeID

	// Caddy placeholder for client cert subject DN (available when TLS policy requires client cert).
	const certSubjectPlaceholder = "{http.request.tls.client.subject}"

	// forward_auth pattern: reverse_proxy rewritten to the check endpoint.
	// Bounded request_buffers preserves POST/PUT/PATCH bodies for the
	// backend without unbounded pre-auth buffering. Non-2xx = 403.
	check := map[string]any{
		"handler":         "reverse_proxy",
		"upstreams":       []any{map[string]any{"dial": panelDial(r.PanelBaseURL)}},
		"request_buffers": authRequestBodyMaxBytes,
		"headers": map[string]any{
			"request": map[string]any{
				"set":    authHeaders(r, certSubjectPlaceholder),
				"delete": []string{"Content-Length"},
			},
		},
		"rewrite": map[string]any{
			"method": "GET",
			"uri":    checkPath,
		},
		"handle_response": []any{
			// 2xx: auth passed - continue to next handler.
			map[string]any{
				"match": map[string]any{"status_code": []int{2}},
			},
			// non-2xx: block with 403.
			map[string]any{
				"routes": []any{
					map[string]any{
						"handle": []any{
							map[string]any{
								"handler":     "static_response",
								"status_code": 403,
								"body":        "Forbidden\n",
							},
						},
						"terminal": true,
					},
				},
			},
		},
	}
	// An https panel URL must be dialed over verified TLS: the callback
	// carries the route token, and its 2xx is the authorization decision.
	if u, err := url.Parse(r.PanelBaseURL); err == nil && u.Scheme == "https" {
		check["transport"] = map[string]any{
			"protocol": "http",
			"tls":      map[string]any{"server_name": u.Hostname()},
		}
	}

	return map[string]any{
		"handler": "subroute",
		"routes": []any{
			map[string]any{
				"handle": []any{
					// Inject cert subject header before the auth subrequest.
					map[string]any{
						"handler": "headers",
						"request": map[string]any{
							"set": map[string]any{
								"X-Mtls-Subject": []string{certSubjectPlaceholder},
							},
						},
					},
					check,
				},
			},
		},
	}
}

// panelDial extracts the host:port dial target from a panel base URL.
func panelDial(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "127.0.0.1:8080"
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

// pathRewriteHandlers maps /<PathPrefix>/rest to /<UpstreamPathPrefix>/rest
// for External routes only. Both values are validated at write time.
func pathRewriteHandlers(r Route) []any {
	if !r.External || r.Kind == "redirect" {
		return nil
	}
	up := strings.TrimSuffix(r.UpstreamPathPrefix, "/")
	if p := strings.TrimSuffix(r.PathPrefix, "/"); r.StripPathPrefix && p != "" {
		// Case-insensitive like Caddy's path matcher; the result always starts
		// with "/" (bare /tok becomes up+"/"). "$" escaped for regexp expansion.
		return []any{map[string]any{"handler": "rewrite", "path_regexp": []any{map[string]any{
			"find":    "(?i)^" + regexp.QuoteMeta(p) + "(?:/|$)",
			"replace": strings.ReplaceAll(up, "$", "$$") + "/",
		}}}}
	}
	if up != "" {
		// No "?" in uri: Caddy keeps the original query string.
		return []any{map[string]any{"handler": "rewrite", "uri": up + "{http.request.uri.path}"}}
	}
	return nil
}
