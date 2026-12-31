package caddyapi

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Stream proxy support (L4 - TCP/UDP forward) via the mholt/caddy-l4
// module. Each StreamRoute becomes one server entry in apps.layer4.servers
// listening on the requested port + protocol(s) and forwarding to
// configured upstreams with optional LB, matchers, proxy-protocol, and CIDR ACL.
//
// Stock caddy doesn't ship caddy-l4; the custom image
// (deploy/caddy/Dockerfile, xcaddy --with github.com/mholt/caddy-l4)
// is required. NodeSettings.Layer4ModuleAvailable gates emission so a
// fleet that hasn't upgraded yet doesn't get its config rejected.
//
// JSON shapes follow the caddy-l4 module schema (verified against the module
// source) and are exercised by TestBuildLayer4* and the /load fixture test in
// internal/integration (layer4_load_test.go):
//   - proxy handler:    {"handler":"proxy","upstreams":[{"dial":[...]}],
//                        "load_balancing":{"selection":{"policy":...}},
//                        "proxy_protocol":"v1"|"v2"}            (string, not object)
//   - proxy_protocol in: {"handler":"proxy_protocol"} prepended to the handle
//                        chain (it is a handler, not a listener wrapper; the
//                        receiver auto-detects v1/v2)
//   - SNI matcher:      {"tls":{"sni":[...]}}
//   - http_host matcher: {"http":[{"host":[...]}]}
//   - CIDR ACL:         remote_ip is a MATCHER, not a handler - deny/allow are
//                        terminal "close" routes gated by {"remote_ip":{"ranges"}}
//                        (allow uses {"not":[{"remote_ip":...}]}) before proxy.

// StreamUpstream is one entry in the upstream pool for a StreamRoute.
type StreamUpstream struct {
	Address string // host:port or ip:port
	Weight  int    // stored only; caddy-l4 v0.1.1 has no upstream weight
}

// StreamRoute is the panel-side representation of one L4 forward.
type StreamRoute struct {
	ID           int64
	Protocol     string // "tcp" | "udp" | "both"
	ListenPort   int
	UpstreamIP   string // legacy single-upstream; used when Upstreams is empty
	UpstreamPort int    // legacy single-upstream
	Revision     int64  // stream_routes.revision when rendered; quarantine compares it

	// Advanced fields (migration 00061).
	Upstreams    []StreamUpstream // overrides UpstreamIP/UpstreamPort when non-empty
	MatchMode    string           // "any" (default) | "sni" | "http_host" | "rdp"
	MatchValues  []string         // SNI names or HTTP Host values to match
	LBPolicy     string           // "round_robin" | "random" | "least_conn" | "first"
	ProxyProtoIn string           // listener-level proxy-protocol: "none"|"v1"|"v2"
	// ProxyProtoTrusted are the balancer CIDRs allowed to send a PROXY header;
	// empty with ProxyProtoIn set fails closed (every connection is closed).
	ProxyProtoTrusted []string
	ProxyProtoOut     string   // upstream-level proxy-protocol: "none"|"v1"|"v2"
	CIDRAllow         []string // CIDRs that are explicitly permitted
	CIDRDeny          []string // CIDRs that are explicitly blocked (checked first)
	TargetRejected    bool     // close a shared RDP prefix while its target is unresolved
}

// NormalizeStreamMatchValues keeps equivalent stored hosts together. An empty
// host list would turn the listener into a catch-all.
func NormalizeStreamMatchValues(mode string, values []string) ([]string, error) {
	if mode != "sni" && mode != "http_host" {
		return values, nil
	}
	hosts, ok := normalizeHostMatchers(values, mode == "http_host")
	if !ok || len(hosts) == 0 {
		return nil, fmt.Errorf("%s requires valid host matchers", mode)
	}
	return hosts, nil
}

// buildLayer4App turns a list of stream routes into the `apps.layer4`
// JSON block. Returns nil when no routes are configured so we don't emit
// an empty servers map (Caddy tolerates it, but it noises up audits).
//
// Each StreamRoute becomes 1 or 2 servers (tcp and/or udp). The server
// key is "<proto>_<port>" so two routes on the same port with different
// protocols don't collide.
func buildLayer4App(routes []StreamRoute) map[string]any {
	if len(routes) == 0 {
		return nil
	}
	servers := map[string]any{}
	for _, r := range routes {
		if SharesHTTPPort(r) {
			continue // emitted as a listener wrapper on srv0, see buildSharedPortWrapper
		}
		for _, p := range protoList(r.Protocol) {
			key := p + "_" + itoa(r.ListenPort)
			// First route keeps a shared listener; callers reject the clash upstream.
			if _, taken := servers[key]; taken {
				continue
			}
			servers[key] = buildL4Server(p, r)
		}
	}
	if len(servers) == 0 {
		return nil
	}
	return map[string]any{"servers": servers}
}

// SharesHTTPPort reports whether the route rides on the HTTP server's own
// :80/:443 listener instead of binding a port of its own. Only RDP can do
// that: its first bytes (a TPKT/X.224 Connection Request) never look like
// TLS or HTTP, so the two can be told apart on one socket.
func SharesHTTPPort(r StreamRoute) bool {
	return r.MatchMode == "rdp" && (r.ListenPort == 80 || r.ListenPort == 443)
}

// sharedPortMatchingTimeout bounds how long a new connection on :80/:443 may
// stay silent while the RDP matcher waits for its first bytes. Browsers and
// TLS clients speak first, so they are classified at once; a connection that
// sends nothing for this long is closed instead of being handed to HTTP.
const sharedPortMatchingTimeout = "10s"

// buildSharedPortWrapper returns the caddy.listeners.layer4 wrapper that
// peels RDP connections off srv0's :80/:443 listeners, or nil when no route
// shares an HTTP port. srv0 listens on both ports and a listener wrapper
// applies to every listener of its server, so each route also matches the
// local port. A connection that matches no route falls through to the next
// wrapper (tls on :443, plain HTTP on :80) untouched.
//
// Several RDP streams can share a port, told apart by login prefix (the
// mstshash cookie the client sends). Prefixed routes come first, longest
// prefix first; the stream without a prefix is the default and goes last.
//
// The CIDR ACL sits in a subroute behind the RDP match: as a sibling route it
// would close non-RDP (HTTPS) connections too, for every site on the port.
func buildSharedPortWrapper(routes []StreamRoute) map[string]any {
	var out []any
	for _, port := range []int{80, 443} {
		var group []StreamRoute
		for _, r := range routes {
			if SharesHTTPPort(r) && r.ListenPort == port {
				group = append(group, r)
			}
		}
		slices.SortStableFunc(group, func(a, b StreamRoute) int {
			return longestPrefix(b) - longestPrefix(a)
		})
		seen := map[string]bool{}
		for _, r := range group {
			// First stream keeps a prefix (or the default); callers reject the clash upstream.
			keys := StreamListenerKeys(r)
			if slices.ContainsFunc(keys, func(k string) bool { return seen[k] }) {
				continue
			}
			for _, k := range keys {
				seen[k] = true
			}
			rdp := map[string]any{}
			if len(r.MatchValues) > 0 {
				rdp["cookie_hash_regexp"] = rdpLoginPattern(r.MatchValues)
			}
			var handler map[string]any
			if r.TargetRejected {
				handler = map[string]any{"handler": "close"}
			} else {
				inner := append(buildL4ACLRoutes(r), map[string]any{"handle": []any{buildProxyHandler("tcp", r)}})
				handler = map[string]any{"handler": "subroute", "routes": inner}
			}
			out = append(out, map[string]any{
				"match": []any{map[string]any{
					"rdp": rdp,
					"vars_regexp": map[string]any{
						"{l4.conn.local_addr}": map[string]any{"pattern": ":" + itoa(port) + "$"},
					},
				}},
				"handle": []any{handler},
			})
		}
	}
	if len(out) == 0 {
		return nil
	}
	return map[string]any{
		"wrapper":          "layer4",
		"matching_timeout": sharedPortMatchingTimeout,
		"routes":           out,
	}
}

// rdpLoginPattern matches an mstshash cookie that starts with any of the
// prefixes, case-insensitively. Prefixes are validated on save to a charset
// with no regexp or placeholder syntax; QuoteMeta still escapes the dots.
func rdpLoginPattern(prefixes []string) string {
	q := make([]string, len(prefixes))
	for i, p := range prefixes {
		q[i] = regexp.QuoteMeta(p)
	}
	return "(?i)^(?:" + strings.Join(q, "|") + ")"
}

func longestPrefix(r StreamRoute) int {
	n := 0
	for _, p := range r.MatchValues {
		n = max(n, len(p))
	}
	return n
}

// buildL4Server builds the caddy-l4 server object for one proto+route combo.
func buildL4Server(proto string, r StreamRoute) map[string]any {
	listenAddr := proto + "/:" + itoa(r.ListenPort)

	// Inner routes: CIDR ACL (terminal "close") first so denied/non-allowed
	// sources never reach an upstream, then the proxy route.
	inner := buildL4ACLRoutes(r)
	proxyRoute := map[string]any{"handle": []any{buildProxyHandler(proto, r)}}
	if m := buildL4Matcher(r); m != nil {
		proxyRoute["match"] = []any{m}
	}
	inner = append(inner, proxyRoute)

	var routes []any
	if r.ProxyProtoIn == "v1" || r.ProxyProtoIn == "v2" {
		// Decode the PROXY header BEFORE any ACL/matcher runs, so remote_ip and
		// SNI see the real client - not the upstream LB's socket peer. The
		// decoded connection is handed to a subroute carrying the ACL + proxy
		// routes. (Matchers on sibling routes would see the raw, pre-decode
		// connection, which is the access-control bypass we are avoiding.)
		// The header is an unauthenticated claim, so only trusted balancers may
		// reach the decoder; anyone else is closed on their real socket address.
		closeAll := map[string]any{"handle": []any{map[string]any{"handler": "close"}}}
		trusted, ok := storedRanges(r.ProxyProtoTrusted)
		if !ok || len(trusted) == 0 {
			return map[string]any{"listen": []string{listenAddr}, "routes": []any{closeAll}}
		}
		routes = []any{
			map[string]any{
				"match": []any{map[string]any{
					"not": []any{map[string]any{"remote_ip": map[string]any{"ranges": trusted}}},
				}},
				"handle": closeAll["handle"],
			},
			map[string]any{
				"handle": []any{
					map[string]any{"handler": "proxy_protocol", "timeout": "5s", "allow": trusted},
					map[string]any{"handler": "subroute", "routes": inner},
				},
			},
		}
	} else {
		routes = inner
	}

	return map[string]any{
		"listen": []string{listenAddr},
		"routes": routes,
	}
}

// buildL4ACLRoutes emits terminal "close" routes implementing the CIDR ACL.
// remote_ip is a matcher (not a handler): deny ranges close directly; an
// allow-list closes everyone NOT in it via the "not" matcher.
func buildL4ACLRoutes(r StreamRoute) []any {
	var routes []any
	closeHandle := []any{map[string]any{"handler": "close"}}
	deny, denyOK := storedRanges(r.CIDRDeny)
	allow, allowOK := storedRanges(r.CIDRAllow)
	if !denyOK || !allowOK {
		return []any{map[string]any{"handle": closeHandle}}
	}
	if len(deny) > 0 {
		routes = append(routes, map[string]any{
			"match":  []any{map[string]any{"remote_ip": map[string]any{"ranges": deny}}},
			"handle": closeHandle,
		})
	}
	if len(allow) > 0 {
		routes = append(routes, map[string]any{
			"match": []any{map[string]any{
				"not": []any{map[string]any{"remote_ip": map[string]any{"ranges": allow}}},
			}},
			"handle": closeHandle,
		})
	}
	return routes
}

// buildL4Matcher returns the match block for SNI or http_host modes, nil for "any".
// Falls back to nil (any) when MatchValues is empty to avoid null arrays in Caddy JSON.
func buildL4Matcher(r StreamRoute) map[string]any {
	if r.MatchMode == "rdp" {
		// RDP Connection Request (TPKT + X.224); takes no values.
		return map[string]any{"rdp": map[string]any{}}
	}
	if len(r.MatchValues) == 0 {
		// Never emit {"tls":{"sni":null}} or {"http":[{"host":null}]}.
		return nil
	}
	switch r.MatchMode {
	case "sni":
		// caddy-l4 TLS SNI matcher: {"tls": {"sni": [...]}}
		return map[string]any{
			"tls": map[string]any{"sni": r.MatchValues},
		}
	case "http_host":
		// caddy-l4 HTTP host matcher: {"http": [{"host": [...]}]}
		return map[string]any{
			"http": []any{map[string]any{"host": r.MatchValues}},
		}
	}
	return nil
}

// buildProxyHandler emits the proxy handler with upstreams and optional LB.
func buildProxyHandler(proto string, r StreamRoute) map[string]any {
	upstreams := buildUpstreamList(proto, r)
	h := map[string]any{
		"handler":   "proxy",
		"upstreams": upstreams,
	}

	// LB policy when more than one upstream or explicitly set.
	if policy := normLBPolicy(r.LBPolicy); len(upstreams) > 1 || (policy != "" && policy != "round_robin") {
		// caddy-l4 calls the key "selection", unlike http reverse_proxy's "selection_policy".
		h["load_balancing"] = map[string]any{
			"selection": map[string]any{"policy": policy},
		}
	}

	// Pool failover. TCP only: a UDP dial never fails and a TCP probe of a UDP
	// backend would mark the whole pool down. caddy-l4 v0.1.1 cannot set a
	// connect timeout on the proxy dial, so active probes drop blackholed backends.
	if proto == "tcp" && len(upstreams) > 1 {
		lb := h["load_balancing"].(map[string]any)
		lb["try_duration"], lb["try_interval"] = "5s", "250ms"
		h["health_checks"] = map[string]any{
			"active":  map[string]any{"interval": "10s", "timeout": "3s"},
			"passive": map[string]any{"fail_duration": "15s", "max_fails": 1},
		}
	}

	// PROXY protocol to the upstream: a plain "v1"/"v2" string on the handler.
	if r.ProxyProtoOut == "v1" || r.ProxyProtoOut == "v2" {
		h["proxy_protocol"] = r.ProxyProtoOut
	}

	return h
}

// buildUpstreamList converts StreamRoute upstreams into caddy-l4 dial entries.
// caddy-l4 dials TCP unless the address names another network.
func buildUpstreamList(proto string, r StreamRoute) []any {
	network := ""
	switch {
	case proto == "udp":
		network = "udp/"
	case len(r.Upstreams) > 1:
		// caddy-l4 shares health state by dial string and keeps it across
		// reloads. A distinct spelling stops a later single-upstream stream from
		// inheriting a "down" mark that nothing would ever clear.
		network = "tcp/"
	}
	if len(r.Upstreams) > 0 {
		out := make([]any, 0, len(r.Upstreams))
		for _, u := range r.Upstreams {
			// No weight: caddy-l4 v0.1.1 rejects it and a stored one would fail the whole /load.
			out = append(out, map[string]any{"dial": []string{network + u.Address}})
		}
		return out
	}
	// Legacy single-upstream path.
	return []any{map[string]any{"dial": []string{network + dial(r.UpstreamIP, r.UpstreamPort)}}}
}

// normLBPolicy normalises empty / unknown values to the caddy-l4 default.
func normLBPolicy(p string) string {
	switch p {
	case "random", "least_conn", "first":
		return p
	}
	return "round_robin"
}

// StreamListenerKeys returns the "<proto>_<port>" listeners a route binds.
// An RDP stream on 80/443 binds no listener; it owns its login prefixes on
// that port instead ("rdp_<port>_<prefix>", "*" for the default stream).
func StreamListenerKeys(r StreamRoute) []string {
	var keys []string
	if SharesHTTPPort(r) {
		if len(r.MatchValues) == 0 {
			return []string{"rdp_" + itoa(r.ListenPort) + "_*"}
		}
		for _, p := range r.MatchValues {
			keys = append(keys, "rdp_"+itoa(r.ListenPort)+"_"+strings.ToLower(p))
		}
		return keys
	}
	for _, p := range protoList(r.Protocol) {
		keys = append(keys, p+"_"+itoa(r.ListenPort))
	}
	return keys
}

func protoList(p string) []string {
	switch p {
	case "udp":
		return []string{"udp"}
	case "both":
		return []string{"tcp", "udp"}
	default:
		return []string{"tcp"}
	}
}
