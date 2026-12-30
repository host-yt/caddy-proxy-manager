package caddyapi

import (
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// NodeSettings carries per-node TLS + ACME knobs needed to build a full
// Caddy JSON config.
//
// PanelRoute (when non-nil) is prepended to the route list on every push.
// It is the panel's self-bootstrap route: the operator pointed their
// public panel domain (e.g. proxy.example.com) at this node's IP via DNS,
// and we want Caddy to forward those requests back to the app container
// without the operator having to first log in and create a client+service
// just to expose the panel itself. This route is "virtual" - it does not
// live in the routes table, so it cannot be edited from the admin UI.
type NodeSettings struct {
	ACMEEmail   string
	ACMEStaging bool
	// ACMECaURL selects the ACME CA: "" or "letsencrypt"=LE default, "zerossl"=ZeroSSL, else=custom URL.
	ACMECaURL   string
	ACMEEabKID  string // ZeroSSL EAB key ID
	ACMEEabHMAC string // ZeroSSL EAB HMAC key (plaintext)
	AskURL      string // e.g. http://app:8080/internal/ask
	PanelRoute  *Route

	// AdminListen sets the node Caddy Admin API bind address. Default (empty)
	// = "0.0.0.0:2019" (docker-bridge-scoped; compose never publishes 2019).
	//
	// Accepts a filesystem socket - "unix//sockets/caddy-admin.sock|0666",
	// verified against caddy 2.11.4 - which takes the admin API off TCP
	// entirely: it then has no address a proxy upstream can name. The panel
	// reaches it over a shared volume (CADDY_ADMIN_URL=unix:///...), a remote
	// node through its agent. A shared-namespace deployment can instead set
	// "127.0.0.1:2019" to bind loopback. Driven by panel env
	// HPG_CADDY_ADMIN_LISTEN, per node via HPG_CADDY_ADMIN_LISTEN_NODES.
	AdminListen string

	// CacheModuleAvailable gates emission of the Souin cache-handler
	// blocks (apps.cache + per-route handler). Stock caddy:2.8 returns
	// "unknown app" / "unknown handler" and rejects the entire config,
	// taking the node offline; only flip this on once every target node
	// runs the custom Caddy image (deploy/caddy/Dockerfile, xcaddy build
	// with caddy-cache-handler). Driven by env CACHE_HANDLER_AVAILABLE=1
	// or the per-node `cache_handler_available` column.
	CacheModuleAvailable bool

	// Layer4ModuleAvailable gates emission of the apps.layer4 block.
	// Same rationale as CacheModuleAvailable: stock Caddy without
	// mholt/caddy-l4 rejects the whole config. Driven by env
	// LAYER4_AVAILABLE=1.
	Layer4ModuleAvailable bool
	StreamRoutes          []StreamRoute

	// RateLimitModuleAvailable gates per-route rate_limit handler emission
	// (mholt/caddy-ratelimit). Env: RATE_LIMIT_AVAILABLE=1. Stock Caddy
	// rejects the unknown handler name, taking the node offline.
	RateLimitModuleAvailable bool
	// The automatic WSS limiter requires an explicit node declaration.
	WstunnelRateLimit bool

	// WAFModuleAvailable gates the per-route coraza WAF handler. Env:
	// WAF_MODULE_AVAILABLE=1. Non-stock (corazawaf/coraza-caddy).
	WAFModuleAvailable bool
	// WAFFailOpen mirrors the waf.fail_open setting onto every route.
	WAFFailOpen bool

	// GeoModuleAvailable gates the per-route maxmind_geolocation matcher + geo
	// blocking. Env: GEOIP_AVAILABLE=1 (config.GeoIPAvailable). Non-stock
	// (maxmind/caddy-maxmind-geolocation); stock Caddy rejects the whole /load.
	GeoModuleAvailable bool

	// DNS01ModuleAvailable gates emission of DNS-01 wildcard automation
	// policies (the caddy-dns provider issuer). Stock Caddy rejects an
	// unknown DNS provider module and fails the whole /load, same footgun as
	// Cache/Layer4 but a bigger blast radius (TLS failure can stall issuance
	// for non-wildcard sites too). Env DNS01_AVAILABLE=1; default off.
	DNS01ModuleAvailable bool

	// WildcardPolicies is the per-node set of wildcard zones to issue via
	// DNS-01, each with its decrypted provider credential. Built by the routes
	// service from dns_providers x routes(wildcard_zone) for this node. Only
	// emitted when DNS01ModuleAvailable is true.
	WildcardPolicies []WildcardPolicy

	// ErrorBranding feeds the shared HTML template used by maintenance
	// pages + handle_errors (404/403/5xx). Empty fields fall back to a
	// neutral deep-gray skin so a brand-less install still looks clean.
	ErrorBranding ErrorBranding

	// WstunnelRoute, when non-nil, adds a reverse-proxy route for the wstunnel
	// WebSocket server that lets customers tunnel WG over HTTPS when UDP is blocked.
	WstunnelRoute *WstunnelRoute

	// AccessLogURL, when non-empty, enables structured JSON access logging on
	// the node. Caddy writes to a rolling file (AccessLogFilePath); the
	// node-agent tails it and forwards lines to the panel's authenticated
	// /internal/access-log. Empty = logs stay on Caddy's stderr.
	AccessLogURL string

	// MTLSFailOpen controls the client_authentication mode for mTLS routes.
	// true = "request" (present cert if available, never block); false (default)
	// = "require_and_verify" (deny handshake when no valid cert presented).
	MTLSFailOpen bool

	// PQCurveAvailable gates the per-host PQ-only connection policy
	// (curves=[x25519mlkem768] + protocol_min=tls1.3). Caddy < 2.10 does not
	// know that curve name and rejects the WHOLE /load, which would freeze
	// every route on the node - same footgun as the WAF/Geo/DNS module gates.
	// Derived from the node's declared caddy_version via CaddySupportsPQCurve;
	// unknown version = false.
	PQCurveAvailable bool

	// ProxyProtocolIn enables the stock caddy.listeners.proxy_protocol wrapper
	// on srv0 so Caddy reads the real client IP from a PROXY protocol header
	// prepended by an upstream L4 balancer/tunnel instead of seeing its peer
	// IP. Default false: existing nodes must see zero config change.
	//
	// SECURITY: a PROXY header is a trusted, unauthenticated claim of client
	// IP - ProxyProtocolAllow should always be set to the balancer's own
	// address(es) in production, or any peer that can reach this listener
	// can spoof its source IP and bypass geo/WAF/rate-limit checks.
	ProxyProtocolIn bool
	// ProxyProtocolAllow is the comma-separated CIDR/IP allow-list (raw DB
	// value, already validated on save). Empty = accept the header from any peer.
	ProxyProtocolAllow string
	// ProxyProtocolTimeoutMs bounds how long Caddy waits for the PROXY header
	// before giving up on the connection. 0 falls back to 5000ms.
	ProxyProtocolTimeoutMs int

	// TrustCloudflareIP makes srv0 treat CloudflareRanges as trusted hops and
	// take the real client IP from CF-Connecting-IP. Without it Caddy sees the
	// CF edge IP everywhere: access logs, rate-limit keys, upstream XFF.
	//
	// SECURITY: the header is only honoured for peers inside the trusted ranges,
	// so a client reaching the origin directly cannot spoof its IP. Both keys are
	// omitted entirely when off, so nodes see byte-identical JSON (drift-hash).
	TrustCloudflareIP bool
	// CloudflareRanges is the edge CIDR allow-list backing TrustCloudflareIP,
	// passed in as data so this package stays dependency-free.
	CloudflareRanges []string

	// ManualCerts are operator-imported TLS certificates to load into Caddy's
	// cert pool (apps.tls.certificates.load_pem) so the node serves them for
	// their SNI instead of trying ACME. Built by the routes service from
	// manual_certs linked to a route on this node, with the private key already
	// decrypted. A loaded cert takes precedence over on-demand automation, so a
	// domain with a manual cert never hits the ACME/ask path.
	ManualCerts []ManualCertPEM
}

// ManualCertPEM is one operator-imported certificate for load_pem. CertPEM is
// the leaf followed by any intermediate chain (concatenated); KeyPEM is the
// decrypted private key. Both are PEM text.
type ManualCertPEM struct {
	CertPEM string
	KeyPEM  string
}

// AccessLogFilePath is the on-node file both Caddy (writer) and the node-agent
// (tailer/forwarder) agree on. Mount a shared volume here in the node compose.
const AccessLogFilePath = "/var/log/caddy/access.log"

// WAFAuditLogFilePath is the Coraza NDJSON audit log. The WAF handler writes
// here (SecAuditLog) and the node-agent tails it (HPG_CADDY_WAF_AUDIT_LOG),
// parsing each line into a waf_events row via POST /api/node/waf/events.
const WAFAuditLogFilePath = "/var/log/caddy/waf-audit.log"

// WstunnelRoute carries the node-level data for the wstunnel Caddy route.
type WstunnelRoute struct {
	NodeID   int64
	Hostname string // node's public hostname (e.g. "p1-tunel.node.example.com")
	Port     int    // loopback port where wstunnel server binds
}

// WildcardPolicy describes one DNS-01 automation policy: a *.Zone cert
// (plus the apex Zone itself) issued through Provider. Fields is the decrypted
// credential field map (registry key -> value); it must never be logged.
type WildcardPolicy struct {
	Zone     string            // apex, e.g. "customer.com"
	Provider string            // registry slug, e.g. "cloudflare"
	Fields   map[string]string // decrypted credentials; never logged
}

// dnsZones lists the zones whose DNS-01 policy BuildNodeConfig will emit.
func dnsZones(s NodeSettings) []string {
	if !s.DNS01ModuleAvailable {
		return nil
	}
	var out []string
	for _, wp := range s.WildcardPolicies {
		if providerJSON(wp.Provider, wp.Fields) != nil {
			out = append(out, wp.Zone)
		}
	}
	return out
}

// mtlsHTTPRedirectRoute redirects cleartext requests for every hostname that
// carries an mTLS route, ahead of all other routes. Client auth is a property
// of the hostname's TLS policy, so it covers sibling routes on that hostname
// too - but buildRoute only forces HTTPS on the mTLS route itself, which left
// an unflagged sibling (another path, or a wildcard route covering the name)
// serving the same hostname over plain HTTP. Hosts are the ones buildRoute
// derives ForceHTTPS from; nil when no route requires a client certificate.
func mtlsHTTPRedirectRoute(routes []Route) map[string]any {
	var hosts []string
	for _, r := range routes {
		if !r.RequireClientCert {
			continue
		}
		for _, h := range r.Hosts {
			if h != "" && !slices.Contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
	}
	if len(hosts) == 0 {
		return nil
	}
	return map[string]any{
		"match": []any{map[string]any{"protocol": "http", "host": hosts}},
		"handle": []any{map[string]any{
			"handler":     "static_response",
			"status_code": 308,
			"headers": map[string]any{
				"Location": []string{"https://{http.request.host}{http.request.uri}"},
			},
		}},
		"terminal": true,
	}
}

// Limit a catch-all's passthrough to the names actually shadowed by a
// legacy prefix. A conflict on app.example must not claim all of *.example.
func portalConflictHosts(hosts []string, conflicts [][]string) []string {
	var out []string
	for _, other := range conflicts {
		if hostSetIsCatchAll(other) {
			return hosts
		}
		for _, host := range hosts {
			for _, sibling := range other {
				a, b := NormalizeHost(host), NormalizeHost(sibling)
				if a == "" || !hostPatternsIntersect(a, b) {
					continue
				}
				// For two wildcard patterns, keep each concrete label.
				labels := strings.Split(a, ".")
				for i, label := range strings.Split(b, ".") {
					if labels[i] == "*" {
						labels[i] = label
					}
				}
				out = append(out, strings.Join(labels, "."))
			}
		}
	}
	return out
}

// A protected prefix cannot match /hpg-portal/* itself. Route login, OAuth
// and 2FA to the panel before a public sibling can consume those requests.
// A protected catch-all has its own passthrough unless a legacy prefix
// takes priority and denies requests in the reserved namespace.
func portalPathRoutes(routes []Route) []any {
	// Preserve HTTPS upgrades even when only the catch-all or another
	// protected prefix on the same host requests one.
	httpsHosts := make(map[string]bool)
	hasWildcard := false
	var conflicts [][]string
	for _, r := range routes {
		conflict := OverlapsPortalPath(r.PathPrefix)
		if conflict {
			conflicts = append(conflicts, r.Hosts)
		}
		if r.ForceHTTPS && (r.PortalProtect || pathSpecificity(r) == 0 || conflict) {
			for _, host := range r.Hosts {
				httpsHosts[NormalizeHost(host)] = true
				hasWildcard = hasWildcard || strings.Contains(host, "*")
			}
		}
	}

	var out []any
	seen := make(map[string]bool)
	for _, r := range routes {
		if !r.PortalProtect || r.PortalDenyOnMisconfig || r.PortalDial == "" {
			continue
		}
		hosts := r.Hosts
		if pathSpecificity(r) == 0 {
			hosts = portalConflictHosts(hosts, conflicts)
		}
		for _, host := range hosts {
			key := NormalizeHost(host)
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			// A wildcard may cover a concrete sibling in either direction.
			// Keep the redirect's own host matcher inside the portal matcher.
			var redirects []string
			if httpsHosts[key] {
				redirects = []string{host}
			} else if hasWildcard || strings.Contains(key, "*") {
				for h := range httpsHosts {
					if hostPatternsIntersect(key, h) {
						redirects = append(redirects, h)
					}
				}
				slices.Sort(redirects)
			}
			out = append(out, portalPassthrough(r, host, redirects))
		}
	}
	return out
}

// withWildcardHosts adds "*.zone" to the host matcher of routes whose zone
// has a live DNS-01 policy. Copies, so the caller's routes stay untouched.
func withWildcardHosts(routes []Route, zones []string) []Route {
	if len(zones) == 0 {
		return routes
	}
	out := slices.Clone(routes)
	for i, r := range out {
		// mTLS/PQ policies match by SNI: "*.zone" would impose them on every
		// other host in the zone.
		if r.WildcardZone == "" || !slices.Contains(zones, r.WildcardZone) || r.RequireClientCert || r.TLSPQOnly {
			continue
		}
		if h := "*." + r.WildcardZone; !slices.Contains(r.Hosts, h) {
			out[i].Hosts = append(slices.Clone(r.Hosts), h)
		}
	}
	return out
}

// providerJSON renders the caddy-dns provider object for an ACME DNS-01
// issuer from the registry: emits {"name": <CaddyModule>, <field key>: <value>}.
// An unknown slug yields nil so the caller drops the policy rather than emit a
// config Caddy would reject. Service-layer validation already gates this.
func providerJSON(slug string, fields map[string]string) map[string]any {
	p, ok := DNSProviderBySlug(slug)
	if !ok || !credentialAccepted(slug, fields) {
		return nil
	}
	out := map[string]any{"name": p.CaddyModule}
	for _, f := range p.Fields {
		if v, ok := fields[f.Key]; ok && v != "" {
			out[f.Key] = v
		}
	}
	return out
}

// ErrorBranding lets the panel customise the look of error / maintenance
// pages served by Caddy (no upstream involved). Logo + link come from
// settings; bg colour defaults to deep slate.
type ErrorBranding struct {
	LogoURL  string // absolute or panel-relative URL
	LogoLink string // where the logo links (e.g. brand homepage)
	BgColor  string // CSS colour value (e.g. "#0f172a")
	Brand    string // short brand label shown under the logo when no image
}

// applyACMECA sets the "ca" and optional "external_account" fields on an ACME
// issuer map based on NodeSettings. Staging overrides CA selection (caller's job).
func applyACMECA(issuer map[string]any, s NodeSettings) {
	caURL := strings.ToLower(strings.TrimSpace(s.ACMECaURL))
	switch caURL {
	case "", "letsencrypt":
		// LE default - no ca field needed
	case "zerossl":
		issuer["ca"] = "https://acme.zerossl.com/v2/DV90"
		if s.ACMEEabKID != "" && s.ACMEEabHMAC != "" {
			issuer["external_account"] = map[string]any{
				"key_id":  s.ACMEEabKID,
				"mac_key": s.ACMEEabHMAC,
			}
		}
	default:
		issuer["ca"] = s.ACMECaURL
	}
}

// adminListenOr returns the configured Caddy Admin API bind or the safe
// bridge-scoped default when unset (CADDY-03).
func adminListenOr(listen string) string {
	if listen == "" {
		return "0.0.0.0:2019"
	}
	return listen
}

// EmptyNodeConfig is the config pushed to a leaving node: no apps, admin bind
// unchanged so a decommission never re-exposes or relocates the admin API.
func EmptyNodeConfig(adminListen string) map[string]any {
	return map[string]any{"admin": map[string]any{"listen": adminListenOr(adminListen)}}
}

// BuildNodeConfig renders the full Caddy JSON config for one node from
// the supplied routes. POST this to /load on the node's Admin API.
//
// Shape (simplified):
//
//	apps.http.servers.srv0.routes = [ ...host-level routes, then app routes... ]
//	apps.tls.automation.on_demand = { ask, rate_limit }
//	apps.tls.automation.policies   = [{ on_demand: true, issuers: [acme(staging?)] }]
func BuildNodeConfig(routes []Route, s NodeSettings) map[string]any {
	return withStreamCloseDelay(buildNodeConfig(routes, s))
}

func buildNodeConfig(routes []Route, s NodeSettings) map[string]any {
	// Terminal routes match first-wins: a host catch-all must never precede a
	// narrower sibling on the same host (it would shadow its auth/deny gate).
	zones := dnsZones(s)
	routes = SortRoutesForEmission(withWildcardHosts(routes, zones))
	out := make([]any, 0, len(routes)+2)
	if rr := mtlsHTTPRedirectRoute(routes); rr != nil {
		out = append(out, rr)
	}
	if s.PanelRoute != nil {
		pr := *s.PanelRoute
		pr.CacheModuleAvailable = s.CacheModuleAvailable
		pr.RateLimitModuleAvailable = s.RateLimitModuleAvailable
		pr.WAFModuleAvailable = s.WAFModuleAvailable
		pr.WAFFailOpen = s.WAFFailOpen
		pr.GeoModuleAvailable = s.GeoModuleAvailable
		out = append(out, BuildRoute(pr))
	}
	if wr := s.WstunnelRoute; wr != nil && wr.Hostname != "" && wr.Port > 0 {
		out = append(out, buildWstunnelCaddyRoute(wr, s.WstunnelRateLimit))
	}
	out = append(out, portalPathRoutes(routes)...)
	for _, r := range routes {
		r.CacheModuleAvailable = s.CacheModuleAvailable
		r.RateLimitModuleAvailable = s.RateLimitModuleAvailable
		r.WAFModuleAvailable = s.WAFModuleAvailable
		r.WAFFailOpen = s.WAFFailOpen
		r.GeoModuleAvailable = s.GeoModuleAvailable
		out = append(out, BuildRoute(r))
	}

	acmeIssuer := map[string]any{
		"module": "acme",
		"email":  s.ACMEEmail,
	}
	applyACMECA(acmeIssuer, s)
	if s.ACMEStaging {
		// Staging overrides any CA selection.
		acmeIssuer["ca"] = "https://acme-staging-v02.api.letsencrypt.org/directory"
	}

	// tls.automation.policies is an ordered, first-match array. Wildcard
	// DNS-01 policies only pick the issuer for their subjects; the eager order
	// comes from tls.certificates.automate below. They MUST come before the
	// subject-less on-demand catch-all, which has to be last. Gated: stock
	// Caddy lacks the caddy-dns module and fails /load.
	policies := make([]any, 0, len(s.WildcardPolicies)+1)
	if s.DNS01ModuleAvailable {
		for _, wp := range s.WildcardPolicies {
			prov := providerJSON(wp.Provider, wp.Fields)
			if prov == nil { // unknown slug - never emit a config Caddy would reject
				continue
			}
			dnsIssuer := map[string]any{
				"module": "acme",
				"email":  s.ACMEEmail,
				"challenges": map[string]any{
					"dns": map[string]any{
						"provider": prov,
					},
				},
			}
			applyACMECA(dnsIssuer, s)
			if s.ACMEStaging {
				dnsIssuer["ca"] = "https://acme-staging-v02.api.letsencrypt.org/directory"
			}
			policies = append(policies, map[string]any{
				// *.zone does NOT cover the bare apex; list both so an apex route works too.
				"subjects": []string{"*." + wp.Zone, wp.Zone},
				"issuers":  []any{dnsIssuer},
			})
		}
	}
	// PQ-only subjects: TLS-ALPN-01 would have to complete a handshake against
	// the PQ-only connection policy, which no CA validator can do today, so the
	// cert would silently stop renewing. Disable that challenge for those
	// subjects and let HTTP-01 (:80) or DNS-01 carry issuance. Still on-demand
	// (same ask endpoint), just a different issuer; placed after the wildcard
	// policies so a PQ host inside a DNS-01 zone keeps its DNS-01 path.
	if subs := pqSubjects(routes, s.PQCurveAvailable); len(subs) > 0 {
		pqIssuer := maps.Clone(acmeIssuer)
		pqIssuer["challenges"] = map[string]any{
			"tls-alpn": map[string]any{"disabled": true},
		}
		policies = append(policies, map[string]any{
			"subjects":  subs,
			"on_demand": true,
			"issuers":   []any{pqIssuer},
		})
	}
	// Catch-all on-demand policy LAST (no subjects) - unchanged behaviour.
	policies = append(policies, map[string]any{
		"on_demand": true,
		"issuers":   []any{acmeIssuer},
	})

	// h1 + h2 only. HTTP/3 (QUIC) dropped: in Caddy v2 the protocol set
	// is server-wide (negotiated at TLS handshake before route match) so
	// per-route toggles were a lie. Browsers fall back to h2 fine and
	// QUIC over WG often fragments past MTU. NPM doesn't ship it either.
	protocols := []string{"h1", "h2"}

	srv0 := map[string]any{
		"listen":    []string{":80", ":443", "[::]:80", "[::]:443"},
		"routes":    out,
		"protocols": protocols,
		"metrics":   map[string]any{}, // exposes Prometheus metrics at admin /metrics
		// handle_errors catches every upstream non-2xx (and Caddy-native
		// errors like "no route matched") and rewrites the response body
		// to the brand-aware HTML page. Routes are matched by the
		// {http.error.status_code} placeholder via `expression`.
		"errors": map[string]any{
			"routes": buildErrorRoutes(s.ErrorBranding),
		},
	}
	// Enable access logging on the server when the panel URL is configured.
	// Do NOT set logger_names: that map keys on hostname, and a "*" key is not a
	// valid host so Caddy ignores it - access entries stay on the default
	// "http.log.access" logger. Our hpg_access writer below captures them via an
	// include on that default name. Empty {} just turns access logging on.
	if s.AccessLogURL != "" {
		srv0["logs"] = map[string]any{}
	}

	// Per-host TLS connection policies: mTLS client-cert enforcement and/or
	// PQ-only key exchange, merged into one entry per SNI. First-match by SNI,
	// so the builder appends a catch-all {} policy: Caddy only supplies a
	// default policy when the list is nil, and an unmatched ClientHello on a
	// non-empty list fails the handshake outright. Skipped when no route opts in.
	if pols := buildConnPolicies(routes, s.MTLSFailOpen, s.PQCurveAvailable); len(pols) > 0 {
		srv0["tls_connection_policies"] = pols
		// Policies match by SNI, requests by Host. Without this a client can
		// handshake under a non-mTLS SNI and put the mTLS host in the Host
		// header (domain fronting). Caddy defaults it on when any policy has
		// client auth; pinned explicitly so the invariant does not rest on a
		// default we do not control.
		if hasClientAuth(pols) {
			srv0["strict_sni_host"] = true
		}
	}

	// listener_wrappers key omitted entirely when disabled - existing nodes
	// must see byte-identical JSON on every rebuild (drift-hash safety).
	lw := buildProxyProtocolWrappers(s)
	if s.Layer4ModuleAvailable {
		if l4 := buildSharedPortWrapper(s.StreamRoutes); l4 != nil {
			// After proxy_protocol (so the ACL sees the real client), before
			// tls (RDP is matched on the raw bytes, ahead of the handshake).
			tlsW := map[string]any{"wrapper": "tls"}
			if lw == nil {
				lw = []any{l4, tlsW}
			} else {
				lw = []any{lw[0], l4, tlsW}
			}
		}
	}
	if lw != nil {
		srv0["listener_wrappers"] = lw
	}

	// Behind Cloudflare every request arrives from a CF edge IP. Declaring the
	// edge ranges trusted lets Caddy resolve the real client IP from
	// CF-Connecting-IP for access logs and upstream X-Forwarded-For.
	if s.TrustCloudflareIP && len(s.CloudflareRanges) > 0 {
		srv0["trusted_proxies"] = map[string]any{
			"source": "static",
			"ranges": s.CloudflareRanges,
		}
		srv0["client_ip_headers"] = []string{"CF-Connecting-IP"}
	}

	tlsApp := map[string]any{
		"automation": map[string]any{
			// NOTE: Caddy 2.8+ removed on_demand.rate_limit (interval/burst)
			// from the JSON schema in favour of the `permission` module.
			// Re-adding it risks the node rejecting the whole config. Burst
			// protection is enforced at the ask endpoint instead (per-IP
			// rate limit + Redis allow/deny decision cache, see caddy_ask.go).
			"on_demand": map[string]any{
				"permission": map[string]any{
					"module":   "http",
					"endpoint": s.AskURL,
				},
			},
			"policies": policies,
		},
	}
	// Operator-imported certs: load them into the pool so the node serves them
	// for their SNI without ACME. A pool cert matches before the subject-less
	// on-demand catch-all fires, so these domains skip issuance entirely. Key
	// omitted when empty so nodes without manual certs see byte-identical JSON.
	certs := map[string]any{}
	if lp := buildLoadPEM(s.ManualCerts); lp != nil {
		certs["load_pem"] = lp
	}
	// Order *.zone + apex up front via DNS-01. Names under a non-on-demand
	// policy never hit the ask endpoint, so subdomains share this one cert.
	if len(zones) > 0 {
		auto := make([]string, 0, 2*len(zones))
		for _, z := range zones {
			auto = append(auto, "*."+z, z)
		}
		certs["automate"] = auto
	}
	if len(certs) > 0 {
		tlsApp["certificates"] = certs
	}

	apps := map[string]any{
		"http": map[string]any{
			"servers": map[string]any{
				"srv0": srv0,
			},
		},
		// Caddy 2.10+ replaced on_demand.ask (string) with permission module.
		"tls": tlsApp,
	}

	// Souin cache module is opt-in per-node: stock caddy:2.8 rejects the
	// whole config when `apps.cache` (or the per-route `cache` handler)
	// appears without the module loaded. Operators flip CacheModuleAvailable
	// only after rebuilding the node image (deploy/caddy/Dockerfile, xcaddy
	// build with caddy-cache-handler).
	if s.Layer4ModuleAvailable && len(s.StreamRoutes) > 0 {
		if l4 := buildLayer4App(s.StreamRoutes); l4 != nil {
			apps["layer4"] = l4
		}
	}

	// Only mount apps.cache when at least one route actually wants caching.
	// Souin wraps EVERY route's response pipeline once it's registered and
	// imposes a 10s backend timeout that kills bursts of parallel asset
	// requests (Vue SPA loads 60+ JS files at once) - cascades to 504.
	cacheNeeded := false
	if s.CacheModuleAvailable {
		// Mirror BuildRoute: only an explicitly public, ungated route emits a
		// cache handler, so nothing else may drag Souin (which wraps every
		// route) into the config either.
		if s.PanelRoute != nil && s.PanelRoute.CacheEnabled && s.PanelRoute.CachePublic && !RouteAuthGated(*s.PanelRoute) {
			cacheNeeded = true
		}
		if !cacheNeeded {
			for _, r := range routes {
				if r.CacheEnabled && r.CachePublic && !RouteAuthGated(r) {
					cacheNeeded = true
					break
				}
			}
		}
	}
	if cacheNeeded {
		apps["cache"] = map[string]any{
			"ttl": "60s",
			// No stale window: serving stale for 60s after TTL can hand a
			// just-logged-out user's page back, and stacks with auth changes.
			// Static routes can opt into stale per-route if ever needed.
			"stale":                 "0s",
			"default_cache_control": "no-store",
			"allowed_http_verbs":    []string{"GET", "HEAD"},
			// Make per-user credentials part of the cache key so two clients
			// with different sessions never collide on one cached entry. Routes
			// behind SSO/basic-auth already skip the cache handler entirely
			// (see caddyapi.BuildRoute), this guards cookie-authed app routes.
			"key": map[string]any{
				"headers": []string{"Cookie", "Authorization"},
			},
			// Higher backend timeout so a slow upstream doesn't blow up
			// parallel asset bursts; 60s matches Caddy's default proxy idle.
			"timeout": map[string]any{
				"backend": "60s",
				"cache":   "10ms",
			},
			"api": map[string]any{
				"basepath": "/souin-api",
				"souin": map[string]any{
					"basepath": "/souin",
				},
			},
		}
	}

	root := map[string]any{
		"admin": map[string]any{
			// Default stays 0.0.0.0:2019: inside the container that is the
			// docker bridge only, not host net, and compose deliberately does
			// NOT publish 2019. It cannot default to 127.0.0.1 because the
			// panel is a separate container and reaches this at
			// http://caddy:2019 over the bridge.
			//
			// The endpoint has no authentication of its own, so the strongest
			// available setting is to take it off TCP: set AdminListen to
			// "unix//sockets/caddy-admin.sock|0666" and point the panel at
			// CADDY_ADMIN_URL=unix:///sockets/caddy-admin.sock over a shared
			// volume. See docs/MULTI_NODE.md for the per-node rollout order.
			"listen": adminListenOr(s.AdminListen),
		},
		"apps": apps,
	}
	// Top-level logging config: "hpg_access" writes structured JSON access logs
	// to a rolling file on the node. Stock Caddy has no HTTP log writer, and the
	// "net" writer speaks raw TCP (not HTTP) - feeding it an HTTP URL either
	// fails config load or silently never delivers. A file writer is stock,
	// robust, and never breaks a node config load. The node-agent tails this
	// file and forwards lines to the panel's authenticated /internal/access-log.
	if s.AccessLogURL != "" {
		root["logging"] = map[string]any{
			"logs": map[string]any{
				"hpg_access": map[string]any{
					"encoder": map[string]any{"format": "json"},
					// Scope to access logs only. Without include, a named log
					// captures ALL Caddy logs (runtime/admin/error), polluting
					// the file with non-access lines the panel must discard.
					// Default access logger name is "http.log.access" (no suffix,
					// since we don't set logger_names on srv0).
					"include": []any{"http.log.access"},
					// Compression replaces the inode the node-agent needs
					// to resume a retained rotation after a restart.
					"writer": map[string]any{
						"output":         "file",
						"filename":       AccessLogFilePath,
						"roll":           true,
						"roll_compress":  false,
						"roll_size_mb":   20,
						"roll_keep":      3,
						"roll_keep_days": 7,
					},
				},
			},
		}
	}
	return root
}

// buildLoadPEM turns operator-imported certs into the apps.tls.certificates
// .load_pem array. Returns nil (not an empty slice) when there are none so the
// key is omitted and manual-cert-less nodes keep byte-identical config. Entries
// missing a cert or key are skipped rather than emitted half-formed, which would
// make Caddy reject the whole /load and take the node offline.
func buildLoadPEM(certs []ManualCertPEM) []any {
	var out []any
	for _, c := range certs {
		if strings.TrimSpace(c.CertPEM) == "" || strings.TrimSpace(c.KeyPEM) == "" {
			continue
		}
		out = append(out, map[string]any{
			"certificate": c.CertPEM,
			"key":         c.KeyPEM,
		})
	}
	return out
}

// hostConnPolicy is the merged TLS connection policy for ONE SNI. Several
// routes can share a host (routes is UNIQUE(domain, path_prefix), plus
// aliases), but a connection policy is matched by SNI before any path is
// known, so it cannot be path-scoped: the options of every route on a host
// collapse into one entry and the strictest wins.
type hostConnPolicy struct {
	caPEM string // non-empty: require a client cert chaining to this CA
	pq    bool   // hybrid ML-KEM only + TLS 1.3 floor
}

// buildConnPolicies returns the tls_connection_policies array for every host
// with at least one route opting into mTLS or PQ-only TLS.
//
// Merge semantics (Caddy matches policies first-match by SNI, one entry per
// SNI or the later ones are dead): a host is mTLS if ANY route on it requires
// a usable client-cert CA, and PQ-only if ANY route on it is PQ-only. Two
// routes on one host with DIFFERENT CAs cannot both be honoured - the first in
// route order (the SELECT is ORDER BY r.id) wins and the conflict is logged.
//
// failOpen=true uses Caddy mode "verify_if_given": a client without a
// certificate is let through, but one that presents a certificate must still
// chain to the configured CA. Mode "request" would accept ANY certificate
// unverified, and its subject reaches RBAC and the upstream as
// X-Mtls-Subject - so fail-open would have meant "anyone can claim any
// identity", not "clients without a certificate are allowed".
// failOpen=false uses "require_and_verify". pqAvailable=false drops the
// curves/protocol_min knob entirely: Caddy < 2.10 does not know
// x25519mlkem768 and rejects the whole /load, freezing every route on the node.
func buildConnPolicies(routes []Route, failOpen, pqAvailable bool) []any {
	mode := "require_and_verify"
	if failOpen {
		mode = "verify_if_given"
	}
	var hosts []string // emission order: first route that opts the host in
	merged := map[string]hostConnPolicy{}
	for _, r := range routes {
		ca := ""
		// Unparsable trust anchor: fail open rather than brick /load.
		if r.RequireClientCert && MTLSCAUsable(r.MTLSCACertPEM) {
			ca = r.MTLSCACertPEM
		}
		pq := r.TLSPQOnly && pqAvailable
		if ca == "" && !pq {
			continue
		}
		for _, h := range r.Hosts {
			cur, seen := merged[h]
			if !seen {
				hosts = append(hosts, h)
			}
			switch {
			case cur.caPEM == "":
				cur.caPEM = ca
			case ca != "" && ca != cur.caPEM:
				slog.Warn("conflicting mTLS trust anchors on one SNI; keeping the first route's CA",
					"sni", h, "dropped_route_id", r.ID)
			}
			cur.pq = cur.pq || pq
			merged[h] = cur
		}
	}
	var out []any
	var prev hostConnPolicy
	for i, h := range hosts {
		p := merged[h]
		if i > 0 && p == prev {
			// Same policy as the previous host (a route's aliases, typically):
			// extend that entry's SNI list instead of emitting a duplicate.
			m := out[len(out)-1].(map[string]any)["match"].(map[string]any)
			m["sni"] = append(m["sni"].([]string), h)
			continue
		}
		pol := map[string]any{"match": map[string]any{"sni": []string{h}}}
		if p.caPEM != "" {
			pol["client_authentication"] = map[string]any{
				"ca": map[string]any{
					"provider":         "inline",
					"trusted_ca_certs": pemCertsToBase64DER(p.caPEM),
				},
				"mode": mode,
			}
		}
		if p.pq {
			// Hybrid ML-KEM only + TLS 1.3 floor: anything else can't even
			// offer the group, so a legacy client is rejected at handshake.
			pol["curves"] = []string{"x25519mlkem768"}
			pol["protocol_min"] = "tls1.3"
		}
		out = append(out, pol)
		prev = p
	}
	if len(out) > 0 {
		// Catch-all: every host without its own policy keeps plain TLS. Without
		// this, enabling mTLS on one host breaks the handshake for all others
		// on the node (including TLS-ALPN-01 renewals).
		out = append(out, map[string]any{})
	}
	return out
}

// hasClientAuth reports whether any emitted connection policy requires or
// requests a client certificate.
func hasClientAuth(pols []any) bool {
	for _, p := range pols {
		if _, ok := p.(map[string]any)["client_authentication"]; ok {
			return true
		}
	}
	return false
}

// pqSubjects lists, in route order and deduplicated, every hostname that ends
// up behind a PQ-only connection policy. Gated by the same pqAvailable flag as
// the policy itself: without the curve the host serves plain TLS and
// TLS-ALPN-01 still works, so the config must stay byte-identical.
func pqSubjects(routes []Route, pqAvailable bool) []string {
	if !pqAvailable {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, r := range routes {
		if !r.TLSPQOnly {
			continue
		}
		for _, h := range r.Hosts {
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// CaddySupportsPQCurve reports whether a node running this Caddy version
// understands the x25519mlkem768 curve name (Caddy >= 2.10, which is the
// release that exposed Go 1.24 hybrid ML-KEM as a configurable curve).
// Unknown, empty or unparsable = false: an older node rejects the entire
// /load on an unknown curve, so the feature must never be flipped on before
// the node proves it is capable.
func CaddySupportsPQCurve(version string) bool {
	v := strings.TrimSpace(version)
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	// Tolerate "2.10.0-beta.1", "2.10.0 h1:..." and friends.
	if i := strings.IndexAny(v, "-+ \t"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return false
	}
	return major > 2 || (major == 2 && minor >= 10)
}

// MTLSCAUsable reports whether a CA PEM bundle yields at least one parsable
// certificate, i.e. whether buildConnPolicies can emit a real trust anchor.
// Callers use it to decide fail-open vs fail-closed before the config is built.
func MTLSCAUsable(pemBundle string) bool {
	return len(pemCertsToBase64DER(pemBundle)) > 0
}

// buildProxyProtocolWrappers returns the srv0 listener_wrappers array for a
// node behind an L4 balancer, or nil when disabled. The stock
// caddy.listeners.proxy_protocol wrapper must run BEFORE tls (it strips the
// PROXY header off the raw connection before the TLS handshake is read), and
// tls must be listed explicitly once listener_wrappers is set - Caddy does
// not implicitly append it. "allow" is omitted when empty; Caddy 2.8+ then
// ignores the PROXY address and keeps the connecting one.
func buildProxyProtocolWrappers(s NodeSettings) []any {
	if !s.ProxyProtocolIn {
		return nil
	}
	wrapper := map[string]any{
		"wrapper": "proxy_protocol",
		"timeout": msDur(s.ProxyProtocolTimeoutMs, 5000),
	}
	if allow, _ := splitCIDRList(s.ProxyProtocolAllow); len(allow) > 0 {
		wrapper["allow"] = allow
	}
	return []any{wrapper, map[string]any{"wrapper": "tls"}}
}

// pemCertsToBase64DER extracts every CERTIFICATE block from a PEM bundle and
// returns each DER body as a base64-StdEncoding string - the form Caddy's
// inline CA pool (tls.ca_pool.source.inline) expects in trusted_ca_certs.
func pemCertsToBase64DER(pemBundle string) []string {
	var out []string
	rest := []byte(pemBundle)
	for {
		block, more := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = more
		if block.Type != "CERTIFICATE" {
			continue
		}
		out = append(out, base64.StdEncoding.EncodeToString(block.Bytes))
	}
	return out
}

// buildWstunnelCaddyRoute returns a raw Caddy route object that proxies
// WebSocket connections from /wg-tunnel on the node hostname to the local
// wstunnel server. Caddy's reverse_proxy handles WebSocket upgrade automatically.
func buildWstunnelCaddyRoute(wr *WstunnelRoute, rateLimit bool) map[string]any {
	id := fmt.Sprintf("hpg_wstunnel_%d", wr.NodeID)
	var handlers []any
	if rateLimit {
		// Only Caddy still knows the client IP before the loopback UDP hop.
		handlers = append(handlers, map[string]any{
			"handler": "rate_limit",
			"rate_limits": map[string]any{
				id: map[string]any{
					"key":        "{http.vars.client_ip}",
					"window":     "3s",
					"max_events": 30,
				},
			},
		})
	}
	handlers = append(handlers, map[string]any{
		"handler": "reverse_proxy",
		"upstreams": []any{
			map[string]any{"dial": fmt.Sprintf("host.docker.internal:%d", wr.Port)},
		},
	})
	return map[string]any{
		"@id": id,
		"match": []any{
			map[string]any{
				"host": []string{wr.Hostname},
				"path": []string{"/wg-tunnel*"},
			},
		},
		"handle": handlers,
	}
}
