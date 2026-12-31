package caddyapi

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSSOCopyHeadersBeforeGate(t *testing.T) {
	for name, r := range map[string]Route{
		"permissive": {},
		"scoped":     {SSOPaths: []string{"/private/*"}, SSOHosts: []string{"app.example.com"}},
		"location":   {LocationRules: []LocationRule{{Path: "/api/*", Action: "proxy", UpstreamHost: "10.0.0.2", UpstreamPort: 80}}},
		"strict":     {SSOStrictMode: true},
	} {
		r.ID, r.Hosts = "1", []string{"app.example.com"}
		r.UpstreamIP, r.UpstreamPort = "10.0.0.1", 80
		r.SSOProviderURL = "https://sso.example.com"
		r.SSOCopyHeaders = []string{" X-Authentik-Username ", "Bad Header", "authorization", "CoOkie", "*"}
		handlers := BuildRoute(r)["handle"].([]any)
		found := false
		for i, handler := range handlers {
			gate := mustJSONAny(t, handler)
			if !strings.Contains(gate, "/outpost.goauthentik.io/auth/caddy") {
				continue
			}
			found = true
			if i == 0 || mustJSONAny(t, handlers[i-1]) != `{"handler":"headers","request":{"delete":["X-Authentik-Username"]}}` {
				t.Errorf("%s: expected identity header deletion before gate", name)
			}
			if !strings.Contains(gate, `"status_code":[2]`) || !strings.Contains(gate, `"X-Authentik-Username":["{http.reverse_proxy.header.X-Authentik-Username}"]`) {
				t.Errorf("%s: missing IdP response copy", name)
			}
		}
		if !found {
			t.Errorf("%s: missing gate", name)
		}
	}
}

func TestBuildRouteBasic(t *testing.T) {
	r := Route{
		ID:           "42",
		Hosts:        []string{"app.example.com"},
		UpstreamIP:   "10.0.0.5",
		UpstreamPort: 30000,
	}
	m := BuildRoute(r)
	b, _ := json.Marshal(m)
	s := string(b)
	for _, want := range []string{`"@id":"route_42"`, `"app.example.com"`, `"10.0.0.5:30000"`, `"terminal":true`} {
		if !strings.Contains(s, want) {
			t.Errorf("output missing %q\nfull: %s", want, s)
		}
	}
}

func TestRouteMaintenanceCustomErrorOverride(t *testing.T) {
	// Custom HTML override -> served verbatim as the maintenance body.
	r := Route{
		ID: "7", Hosts: []string{"x.example.com"}, UpstreamIP: "10.0.0.9", UpstreamPort: 8080,
		MaintenanceMode: true, CustomErrorOverride: true, CustomErrorHTML: "<h1>BRB-CUSTOM</h1>",
	}
	s, _ := json.Marshal(BuildRoute(r))
	if !strings.Contains(string(s), "BRB-CUSTOM") {
		t.Errorf("custom maintenance HTML not used: %s", s)
	}
	// Override branding (no custom HTML) -> branded shell uses the override brand.
	r2 := Route{
		ID: "8", Hosts: []string{"y.example.com"}, UpstreamIP: "10.0.0.9", UpstreamPort: 8080,
		MaintenanceMode: true, CustomErrorOverride: true,
		CustomErrorBranding: ErrorBranding{Brand: "ZZBRAND"},
		ErrorBranding:       ErrorBranding{Brand: "NodeWide"},
	}
	s2, _ := json.Marshal(BuildRoute(r2))
	if !strings.Contains(string(s2), "ZZBRAND") || strings.Contains(string(s2), "NodeWide") {
		t.Errorf("override branding not applied: %s", s2)
	}
}

func TestBuildRouteOutboundIPKey(t *testing.T) {
	b, _ := json.Marshal(BuildRoute(Route{ID: "1", Hosts: []string{"a.example.com"}, UpstreamIP: "10.0.0.5",
		UpstreamPort: 80, OutboundIPMode: "fixed", OutboundIP: "203.0.113.7"}))
	if s := string(b); !strings.Contains(s, `"local_address":"203.0.113.7"`) || strings.Contains(s, `"local_addr"`) {
		t.Errorf("transport must bind via local_address, got %s", s)
	}
}

func TestBuildRouteExternalHTTPS(t *testing.T) {
	r := Route{
		ID:                 "42",
		Hosts:              []string{"node1.example.com"},
		PathPrefix:         "/action/gov/api",
		UpstreamIP:         "adm.tools",
		UpstreamPort:       443,
		UpstreamScheme:     "https",
		External:           true,
		UpstreamHostHeader: "adm.tools",
		ProxySecret:        "s3cr3t-bearer",
	}
	b, _ := json.Marshal(BuildRoute(r))
	s := string(b)
	for _, want := range []string{
		`"adm.tools:443"`,            // static dial to external FQDN
		`"server_name":"adm.tools"`,  // SNI pinned to the origin
		`"Host":["adm.tools"]`,       // Host rewrite to the origin
		`"delete":["Authorization"]`, // inbound gate bearer stripped before forwarding
		`"handler":"subroute"`,       // inbound bearer gate present
		`Bearer s3cr3t-bearer`,       // exact bearer matched
		`"status_code":403`,          // non-matching → 403
	} {
		if !strings.Contains(s, want) {
			t.Errorf("external route missing %q\nfull: %s", want, s)
		}
	}
	// External upstream must NEVER skip TLS verification.
	if strings.Contains(s, "insecure_skip_verify") {
		t.Errorf("external route must verify upstream cert, got %s", s)
	}
	// No dynamic_upstreams for external (static dial lets Caddy resolve).
	if strings.Contains(s, "dynamic_upstreams") {
		t.Errorf("external route should use static dial, got %s", s)
	}
}

func TestBuildRouteEncodeEmission(t *testing.T) {
	base := Route{ID: "9", Hosts: []string{"c.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 30000}
	// Default: encode handler present (gzip+zstd, stock Caddy, no gate).
	on, _ := json.Marshal(BuildRoute(base))
	for _, want := range []string{`"handler":"encode"`, `"zstd"`, `"gzip"`, `"minimum_length":1024`} {
		if !strings.Contains(string(on), want) {
			t.Errorf("default route missing encode %q\nfull: %s", want, on)
		}
	}
	// Opt-out: no encode handler.
	off := base
	off.CompressDisabled = true
	if b, _ := json.Marshal(BuildRoute(off)); strings.Contains(string(b), `"handler":"encode"`) {
		t.Errorf("CompressDisabled route must not emit encode\nfull: %s", b)
	}
	// Redirect has no body to compress.
	red := base
	red.Kind = "redirect"
	red.RedirectURL = "https://x.example.com"
	if b, _ := json.Marshal(BuildRoute(red)); strings.Contains(string(b), `"handler":"encode"`) {
		t.Errorf("redirect route must not emit encode\nfull: %s", b)
	}
}

func TestBuildRouteLoadBalancing(t *testing.T) {
	base := Route{ID: "5", Hosts: []string{"lb.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 30000,
		Upstreams: []Upstream{{Host: "10.0.0.6", Port: 30000, Weight: 3}, {Host: "10.0.0.7", Port: 30000, Weight: 1}}}

	// round_robin: two dials in order + correct policy shape.
	rr := base
	rr.LBPolicy = "round_robin"
	s := mustJSON(rr)
	for _, want := range []string{`"10.0.0.6:30000"`, `"10.0.0.7:30000"`, `"selection_policy":{"policy":"round_robin"}`, `"try_duration":"5s"`} {
		if !strings.Contains(s, want) {
			t.Errorf("round_robin missing %q\nfull: %s", want, s)
		}
	}

	// weighted gated OFF: downgrades to round_robin, no weights key.
	wOff := base
	wOff.LBPolicy = "weighted_round_robin"
	if s := mustJSON(wOff); strings.Contains(s, "weights") || !strings.Contains(s, `"policy":"round_robin"`) {
		t.Errorf("weighted must downgrade to round_robin when gate off\nfull: %s", s)
	}
	// weighted gated ON: emits weights aligned to upstreams.
	wOn := base
	wOn.LBPolicy = "weighted_round_robin"
	wOn.WeightedLBAvailable = true
	if s := mustJSON(wOn); !strings.Contains(s, `"weights":[3,1]`) || !strings.Contains(s, `"policy":"weighted_round_robin"`) {
		t.Errorf("weighted-on must emit weights [3,1]\nfull: %s", s)
	}
	// Stock policies added for issue #13: emitted verbatim, with the params
	// caddy requires for query/random_choose.
	for _, tc := range []struct{ policy, want string }{
		{"first", `"selection_policy":{"policy":"first"}`},
		{"random", `"selection_policy":{"policy":"random"}`},
		{"client_ip_hash", `"selection_policy":{"policy":"client_ip_hash"}`},
		{"random_choose", `"selection_policy":{"choose":2,"policy":"random_choose"}`},
	} {
		p := base
		p.LBPolicy = tc.policy
		if s := mustJSON(p); !strings.Contains(s, tc.want) {
			t.Errorf("%s missing %q\nfull: %s", tc.policy, tc.want, s)
		}
	}
	q := base
	q.LBPolicy = "query"
	q.LBHeaderField = "user"
	if s := mustJSON(q); !strings.Contains(s, `"selection_policy":{"key":"user","policy":"query"}`) {
		t.Errorf("query policy must emit key\nfull: %s", s)
	}

	// No policy => no load_balancing key, unless a pool needs retries.
	if s := mustJSON(base); !strings.Contains(s, `"selection_policy":{"policy":"random"}`) {
		t.Errorf("pool without a policy must still retry\nfull: %s", s)
	}
	single := base
	single.Upstreams = base.Upstreams[:1]
	if s := mustJSON(single); strings.Contains(s, "load_balancing") {
		t.Errorf("no policy must omit load_balancing\nfull: %s", s)
	}
	// Configurable retry timing: whole-second value collapses to "Xs" form.
	custom := base
	custom.LBPolicy = "round_robin"
	custom.LBTryDurationMs = 10000 // 10s
	custom.LBTryIntervalMs = 500   // 500ms (sub-second, stays "ms")
	cs := mustJSON(custom)
	if !strings.Contains(cs, `"try_duration":"10s"`) {
		t.Errorf("custom try_duration 10000ms must emit 10s\nfull: %s", cs)
	}
	if !strings.Contains(cs, `"try_interval":"500ms"`) {
		t.Errorf("custom try_interval 500ms must emit 500ms\nfull: %s", cs)
	}
	// LBTryIntervalMs=0 must emit "0s" (no delay), not the 250ms fallback.
	zero := base
	zero.LBPolicy = "round_robin"
	zero.LBTryIntervalMs = 0
	zs := mustJSON(zero)
	if !strings.Contains(zs, `"try_interval":"0s"`) {
		t.Errorf("LBTryIntervalMs=0 must emit try_interval:0s\nfull: %s", zs)
	}
	if strings.Contains(zs, `"try_interval":"250ms"`) {
		t.Errorf("LBTryIntervalMs=0 must not fall back to 250ms\nfull: %s", zs)
	}
}

func TestBuildRouteHealthChecks(t *testing.T) {
	base := Route{ID: "6", Hosts: []string{"h.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 30000}
	// Active only.
	a := base
	a.HealthURI = "/healthz"
	a.HealthExpectStatus = 200
	s := mustJSON(a)
	for _, want := range []string{`"active"`, `"uri":"/healthz"`, `"interval":"10s"`, `"timeout":"5s"`, `"expect_status":200`} {
		if !strings.Contains(s, want) {
			t.Errorf("active health missing %q\nfull: %s", want, s)
		}
	}
	if strings.Contains(s, `"passive"`) {
		t.Errorf("active-only must omit passive\nfull: %s", s)
	}
	// Passive only.
	p := base
	p.HealthPassive = true
	s = mustJSON(p)
	for _, want := range []string{`"passive"`, `"fail_duration":"30s"`, `"unhealthy_status":[500,502,503,504]`} {
		if !strings.Contains(s, want) {
			t.Errorf("passive health missing %q\nfull: %s", want, s)
		}
	}
	// Neither => no health_checks key.
	if s := mustJSON(base); strings.Contains(s, "health_checks") {
		t.Errorf("no health config must omit health_checks\nfull: %s", s)
	}
}

func TestBuildRouteLBCompositionGuards(t *testing.T) {
	// External route ignores multi-upstream pool + LB/health (single FQDN dial).
	ext := Route{ID: "7", Hosts: []string{"e.example.com"}, UpstreamIP: "adm.tools", UpstreamPort: 443,
		UpstreamScheme: "https", External: true, UpstreamHostHeader: "adm.tools",
		Upstreams: []Upstream{{Host: "10.0.0.6", Port: 443}}, LBPolicy: "round_robin", HealthURI: "/x"}
	s := mustJSON(ext)
	if strings.Contains(s, `"10.0.0.6:443"`) || strings.Contains(s, "load_balancing") || strings.Contains(s, "health_checks") {
		t.Errorf("external route must not gain pool/LB/health\nfull: %s", s)
	}
	// WG resolver route keeps dynamic_upstreams, no static pool, no LB/health.
	wg := Route{ID: "8", Hosts: []string{"w.example.com"}, UpstreamIP: "backend.internal", UpstreamPort: 8080,
		BackendResolver: "10.9.0.1", Upstreams: []Upstream{{Host: "10.0.0.6", Port: 8080}}, LBPolicy: "ip_hash"}
	s = mustJSON(wg)
	if !strings.Contains(s, "dynamic_upstreams") || strings.Contains(s, `"10.0.0.6:8080"`) || strings.Contains(s, "load_balancing") {
		t.Errorf("WG resolver route must keep dynamic_upstreams only\nfull: %s", s)
	}
}

// TestBuildRouteDNSResolverAddr verifies the per-host DNS resolver address is
// host:port valid for both IPv4 and IPv6 literals (IPv6 must be bracketed).
func TestBuildRouteDNSResolverAddr(t *testing.T) {
	// IPv4 resolver, hostname upstream -> dynamic_upstreams with "ip:53".
	v4 := Route{ID: "20", Hosts: []string{"v4.example.com"}, UpstreamIP: "backend.internal",
		UpstreamPort: 8080, DNSResolverIP: "10.9.0.1"}
	s := mustJSON(v4)
	if !strings.Contains(s, "dynamic_upstreams") || !strings.Contains(s, `"10.9.0.1:53"`) {
		t.Errorf("ipv4 resolver must emit dynamic_upstreams with 10.9.0.1:53\nfull: %s", s)
	}
	// IPv6 resolver must be bracketed - "[2001:db8::1]:53", never "2001:db8::1:53".
	v6 := Route{ID: "21", Hosts: []string{"v6.example.com"}, UpstreamIP: "backend.internal",
		UpstreamPort: 8080, DNSResolverIP: "2001:db8::1"}
	s = mustJSON(v6)
	if !strings.Contains(s, `"[2001:db8::1]:53"`) {
		t.Errorf("ipv6 resolver must be bracketed [2001:db8::1]:53\nfull: %s", s)
	}
	if strings.Contains(s, `"2001:db8::1:53"`) {
		t.Errorf("ipv6 resolver must not emit unbracketed ip:port\nfull: %s", s)
	}
}

// TestBuildRouteUpstreamPool exercises edge cases for the multi-upstream pool:
// 0 upstreams, 1 upstream, many upstreams, max_requests, LB policies.
func TestBuildRouteUpstreamPool(t *testing.T) {
	// 0 additional upstreams: falls back to single UpstreamIP:UpstreamPort dial.
	zero := Route{ID: "20", Hosts: []string{"z.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 8080}
	s := mustJSON(zero)
	if !strings.Contains(s, `"10.0.0.5:8080"`) || strings.Contains(s, `"10.0.0.6`) {
		t.Errorf("0-upstream must use single dial only\nfull: %s", s)
	}

	// 1 upstream: pool path with single element (no LB emitted without policy).
	one := Route{ID: "21", Hosts: []string{"o.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 8080,
		Upstreams: []Upstream{{Host: "10.0.0.6", Port: 9090}}}
	s = mustJSON(one)
	if !strings.Contains(s, `"10.0.0.6:9090"`) {
		t.Errorf("1-upstream pool must dial the upstream\nfull: %s", s)
	}
	// No load_balancing key when no policy is chosen.
	if strings.Contains(s, "load_balancing") {
		t.Errorf("1-upstream + no policy must omit load_balancing\nfull: %s", s)
	}

	// Many upstreams + round_robin.
	many := Route{ID: "22", Hosts: []string{"m.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 8080,
		LBPolicy: "round_robin",
		Upstreams: []Upstream{
			{Host: "10.0.0.6", Port: 9000},
			{Host: "10.0.0.7", Port: 9000},
			{Host: "10.0.0.8", Port: 9000},
		}}
	s = mustJSON(many)
	for _, want := range []string{`"10.0.0.6:9000"`, `"10.0.0.7:9000"`, `"10.0.0.8:9000"`, `"policy":"round_robin"`} {
		if !strings.Contains(s, want) {
			t.Errorf("many-upstream round_robin missing %q\nfull: %s", want, s)
		}
	}

	// max_requests emitted only when > 0.
	maxReq := Route{ID: "23", Hosts: []string{"mr.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 8080,
		LBPolicy: "least_conn",
		Upstreams: []Upstream{
			{Host: "10.0.0.6", Port: 9000, MaxRequests: 50},
			{Host: "10.0.0.7", Port: 9000, MaxRequests: 0}, // unlimited: omit key
		}}
	s = mustJSON(maxReq)
	if !strings.Contains(s, `"max_requests":50`) {
		t.Errorf("max_requests>0 must be emitted\nfull: %s", s)
	}
	// The zero-value upstream must not gain a max_requests key.
	// Count occurrences: exactly one "max_requests" in total.
	if strings.Count(s, `"max_requests"`) != 1 {
		t.Errorf("zero max_requests must be omitted; got count %d\nfull: %s", strings.Count(s, `"max_requests"`), s)
	}

	// LB policy: ip_hash.
	ih := Route{ID: "24", Hosts: []string{"ih.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 8080,
		LBPolicy:  "ip_hash",
		Upstreams: []Upstream{{Host: "10.0.0.6", Port: 9000}}}
	if s := mustJSON(ih); !strings.Contains(s, `"policy":"ip_hash"`) {
		t.Errorf("ip_hash policy missing\nfull: %s", s)
	}

	// LB policy: least_conn.
	lc := Route{ID: "25", Hosts: []string{"lc.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 8080,
		LBPolicy:  "least_conn",
		Upstreams: []Upstream{{Host: "10.0.0.6", Port: 9000}}}
	if s := mustJSON(lc); !strings.Contains(s, `"policy":"least_conn"`) {
		t.Errorf("least_conn policy missing\nfull: %s", s)
	}

	// Weighted + gate ON: weights ordered correctly.
	wgt := Route{ID: "26", Hosts: []string{"wg.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 8080,
		LBPolicy: "weighted_round_robin", WeightedLBAvailable: true,
		Upstreams: []Upstream{
			{Host: "10.0.0.6", Port: 9000, Weight: 5},
			{Host: "10.0.0.7", Port: 9000, Weight: 2},
		}}
	s = mustJSON(wgt)
	if !strings.Contains(s, `"weights":[5,2]`) {
		t.Errorf("weighted must emit [5,2]\nfull: %s", s)
	}
}

func mustJSON(r Route) string {
	b, _ := json.Marshal(BuildRoute(r))
	return string(b)
}

func TestStoredProxySettings(t *testing.T) {
	for _, window := range []string{"0s", "-1m", "abc"} {
		for _, policy := range []string{"header", "query"} {
			r := Route{HealthURI: "/%zz", HealthPassive: true, LBPolicy: policy, LBHeaderField: " ",
				RateLimitEnabled: true, RateLimitModuleAvailable: true, RateLimitWindow: window}
			s := mustJSON(r)
			if strings.Contains(s, `"active":`) || !strings.Contains(s, `"passive":`) ||
				!strings.Contains(s, `"window":"1m"`) || !strings.Contains(s, `"policy":"round_robin"`) {
				t.Errorf("invalid %s settings with %q: %s", policy, window, s)
			}
		}
	}
	r := Route{HealthURI: "/health?ready=1", LBPolicy: "query", LBHeaderField: "tenant"}
	if s := mustJSON(r); !strings.Contains(s, `"uri":"/health?ready=1"`) || !strings.Contains(s, `"key":"tenant"`) {
		t.Errorf("valid health or query settings lost: %s", s)
	}
}

func TestBuildRouteRateLimitGated(t *testing.T) {
	base := Route{ID: "11", Hosts: []string{"r.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 30000,
		RateLimitEnabled: true, RateLimitWindow: "30s", RateLimitMaxEvents: 50, RateLimitKey: "static"}
	// Gate OFF: no handler even when enabled.
	if s := mustJSON(base); strings.Contains(s, `"handler":"rate_limit"`) {
		t.Errorf("rate_limit must not emit when module unavailable\nfull: %s", s)
	}
	// Gate ON: correct zone + fields.
	on := base
	on.RateLimitModuleAvailable = true
	s := mustJSON(on)
	for _, want := range []string{`"handler":"rate_limit"`, `"route_11"`, `"window":"30s"`, `"max_events":50`, `"key":"static"`} {
		if !strings.Contains(s, want) {
			t.Errorf("rate_limit missing %q\nfull: %s", want, s)
		}
	}
	// Defaults applied when zero-valued.
	def := Route{ID: "12", Hosts: []string{"r2.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 30000,
		RateLimitEnabled: true, RateLimitModuleAvailable: true}
	// client_ip, not remote.host: behind Cloudflare the peer is the edge IP, so
	// keying on it would put every visitor in one bucket.
	if s := mustJSON(def); !strings.Contains(s, `"window":"1m"`) || !strings.Contains(s, `"max_events":100`) || !strings.Contains(s, `{http.vars.client_ip}`) {
		t.Errorf("rate_limit defaults missing\nfull: %s", s)
	}
}

func TestBuildRouteWAFGated(t *testing.T) {
	base := Route{ID: "13", Hosts: []string{"w.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 30000, WAFEnabled: true, WebSocket: true}
	// Gate OFF: no handler.
	if s := mustJSON(base); strings.Contains(s, `"handler":"waf"`) {
		t.Errorf("waf must not emit when module unavailable\nfull: %s", s)
	}
	// Gate ON, detection-only by default.
	det := base
	det.WAFModuleAvailable = true
	s := mustJSON(det)
	if !strings.Contains(s, `"handler":"waf"`) || !strings.Contains(s, `SecRuleEngine DetectionOnly`) || !strings.Contains(s, `"load_owasp_crs":true`) {
		t.Errorf("waf detection-only missing\nfull: %s", s)
	}
	// Must emit a Coraza JSON audit log so the node-agent can ship events to the
	// panel; without this the WAF events page stays empty even when rules fire.
	if !strings.Contains(s, `SecAuditEngine RelevantOnly`) ||
		!strings.Contains(s, `SecAuditLogFormat JSON`) ||
		!strings.Contains(s, `SecAuditLog `+WAFAuditLogFilePath) {
		t.Errorf("waf must emit Coraza JSON audit log directives\nfull: %s", s)
	}
	if strings.Contains(s, `SecRuleEngine On`) {
		t.Errorf("default WAF must be detection-only, not blocking\nfull: %s", s)
	}
	// Upgrade headers are client-forgeable, so a WS-enabled route must not get
	// any header-matched WAF bypass (#58): the WAF inspects every request.
	if strings.Contains(s, `"Sec-Websocket-Key"`) || strings.Contains(s, `"not":[`) {
		t.Errorf("waf must not be skippable by upgrade headers\nfull: %s", s)
	}
	// Blocking mode.
	blk := det
	blk.WAFBlocking = true
	if s := mustJSON(blk); !strings.Contains(s, `SecRuleEngine On`) {
		t.Errorf("blocking WAF must emit SecRuleEngine On\nfull: %s", s)
	}
	// Custom directives must land AFTER the CRS include and BEFORE SecRuleEngine,
	// else SecRuleRemoveById targets rules that are not parsed yet (#9).
	cust := det
	cust.WAFDirectives = "SecRuleRemoveById 920420"
	s = mustJSON(cust)
	crs := strings.Index(s, `Include @owasp_crs/*.conf`)
	rm := strings.Index(s, `SecRuleRemoveById 920420`)
	eng := strings.Index(s, `SecRuleEngine `)
	if crs < 0 || rm < 0 || eng < 0 || !(crs < rm && rm < eng) {
		t.Errorf("custom WAF directives must sit between the CRS include and SecRuleEngine (crs=%d rm=%d eng=%d)\nfull: %s", crs, rm, eng, s)
	}
}

func TestBuildRoutePortalForwardAuth(t *testing.T) {
	base := Route{ID: "55", Hosts: []string{"p.example.com"}, UpstreamIP: "10.0.0.9", UpstreamPort: 8080}

	// OFF by default: no portal handlers emitted, route is a plain proxy.
	if s := mustJSON(base); strings.Contains(s, "/hpg-portal/verify") || strings.Contains(s, "/hpg-portal/*") {
		t.Errorf("portal must not emit when disabled\nfull: %s", s)
	}

	// Fail-closed: PortalProtect set but no dial => deny, never a silent
	// plain proxy. Absence of the verify URI alone doesn't prove this: a
	// route whose gate was dropped entirely (bug) also has no verify URI
	// while still reaching the backend. Assert the actual outcome instead.
	noDial := base
	noDial.PortalProtect = true
	s := mustJSON(noDial)
	if strings.Contains(s, "/hpg-portal/verify") {
		t.Errorf("portal must not emit without a dial target\nfull: %s", s)
	}
	if strings.Contains(s, "reverse_proxy") || strings.Contains(s, base.UpstreamIP) {
		t.Errorf("no dial target must deny, not silently reach the backend\nfull: %s", s)
	}

	// ON: passthrough subroute + forward_auth to /hpg-portal/verify, with the
	// original Host preserved so the verifier knows the protected host.
	on := base
	on.PortalProtect = true
	on.PortalDial = "app:8080"
	s = mustJSON(on)
	for _, want := range []string{
		`"/hpg-portal/*"`,
		`/hpg-portal/verify`,
		`"dial":"app:8080"`,
		// The panel derives the authorization subject from these, and only
		// from `set`: a `default`/`add` spelling makes the portal deny all.
		`"set":{"Host":["{http.request.host}"],"X-Forwarded-Host":["{http.request.host}"],"X-Forwarded-Method":["{http.request.method}"],"X-Forwarded-Proto":["{http.request.scheme}"],"X-Forwarded-Uri":["{http.request.orig_uri}"],"X-Hpg-Portal-Route":["55"],"X-Real-IP":["{http.vars.client_ip}"]}`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("portal emission missing %q\nfull: %s", want, s)
		}
	}
	// HPG-003: no implicit exceptions. The gate carries no matcher at all, so
	// every request - including a GET for /assets/secret.js - is verified.
	if strings.Contains(s, `"*.js"`) || strings.Contains(s, `"/assets/*"`) {
		t.Errorf("portal must not exempt asset paths by default\nfull: %s", s)
	}

	// Opt-in only: an operator-declared public path is GET/HEAD-scoped and a
	// second matcher set still catches every unsafe method unconditionally.
	byp := on
	byp.PortalPublicPaths = []string{"/assets/*"}
	s = mustJSON(byp)
	if !strings.Contains(s, `{"method":["GET","HEAD"]`) {
		t.Errorf("opted-in portal bypass must be GET/HEAD-scoped\nfull: %s", s)
	}
	if !strings.Contains(s, `{"not":[{"method":["GET","HEAD"]}]}`) {
		t.Errorf("portal must gate all non-GET/HEAD methods\nfull: %s", s)
	}
}

func TestBuildRouteMisconfigDeny(t *testing.T) {
	base := Route{ID: "77", Hosts: []string{"d.example.com"}, UpstreamIP: "10.0.0.9", UpstreamPort: 8080}

	// Portal opted in with no verifier: deny, never proxy to the backend.
	pd := base
	pd.PortalDenyOnMisconfig = true
	s := mustJSON(pd)
	if strings.Contains(s, "reverse_proxy") || strings.Contains(s, "10.0.0.9") {
		t.Errorf("portal misconfig must not proxy upstream\nfull: %s", s)
	}
	for _, want := range []string{`"status_code":503`, `"no-store"`, `portal verifier is unavailable`, `"terminal":true`} {
		if !strings.Contains(s, want) {
			t.Errorf("deny route missing %q\nfull: %s", want, s)
		}
	}

	// mTLS misconfig with fail-closed: same deny, different reason text.
	md := base
	md.MTLSDenyOnMisconfig = true
	s = mustJSON(md)
	if strings.Contains(s, "reverse_proxy") {
		t.Errorf("mtls misconfig must not proxy upstream\nfull: %s", s)
	}
	if !strings.Contains(s, "client certificate enforcement is unavailable") {
		t.Errorf("mtls deny reason missing\nfull: %s", s)
	}
	// Must still be a valid, loadable route object.
	if !strings.Contains(s, `"@id":"route_77"`) || !strings.Contains(s, `"d.example.com"`) {
		t.Errorf("deny route must keep id + host match\nfull: %s", s)
	}

	// Neither flag: unchanged proxy route.
	if s := mustJSON(base); !strings.Contains(s, "reverse_proxy") {
		t.Errorf("plain route must still proxy\nfull: %s", s)
	}
}

func TestBuildRouteCacheSuppressedForAuthGates(t *testing.T) {
	base := Route{
		ID: "88", Hosts: []string{"c.example.com"}, UpstreamIP: "10.0.0.9", UpstreamPort: 8080,
		CacheEnabled: true, CacheTTLSeconds: 30, CacheModuleAvailable: true,
		CachePublic: true, // shared cache is opt-in since the policy inverted
	}
	if s := mustJSON(base); !strings.Contains(s, `"handler":"cache"`) || !strings.Contains(s, "Cache-Control") {
		t.Fatalf("baseline cache route must emit cache + Cache-Control\nfull: %s", s)
	}
	// A cache hit short-circuits before every auth gate, so no cache handler may
	// be emitted; the route now states private/no-store instead of staying silent
	// (a `public` hint let a downstream shared cache replay an authed response).
	rbac := base
	rbac.MTLSPathRules = []MTLSPathRule{{PathPattern: "/admin/*", RequiredRole: "admin"}}
	rbac.PanelBaseURL = "http://app:8080"
	portal := base
	portal.PortalProtect = true
	portal.PortalDial = "app:8080"
	sso := base
	sso.SSOProviderURL = "https://sso.example.com"
	basic := base
	basic.BasicAuthUser, basic.BasicAuthBcrypt = "u", "$2a$10$abc"
	multiBasic := base
	multiBasic.BasicAuthUsers = []BasicAuthUser{{Username: "u", Hash: "$2a$10$abc"}}
	clientCert := base
	clientCert.RequireClientCert = true
	clientCert.MTLSCACertPEM = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----"
	// External upstream + inbound bearer: the local gate runs before Souin, but a
	// `public` response could still be replayed by a CDN without hitting the gate.
	bearer := base
	bearer.External = true
	bearer.UpstreamScheme = "https"
	bearer.ProxySecret = "s3cr3t"
	// Admin-supplied auth handler: not allow-listed, so the route is quarantined
	// rather than cached or served - nothing about it may be publicly cacheable.
	custom := base
	custom.CustomHandlers = `[{"handler":"authentication","providers":{}}]`
	if s := mustJSON(custom); !strings.Contains(s, `"X-Hpg-Quarantine"`) ||
		strings.Contains(s, "public, max-age") {
		t.Errorf("custom-auth-handler route must be quarantined\nfull: %s", s)
	}
	for name, r := range map[string]Route{
		"mtls-rbac": rbac, "portal": portal, "sso": sso, "basic-auth": basic,
		"basic-auth-multi": multiBasic, "client-cert": clientCert, "external-bearer": bearer,
	} {
		s := mustJSON(r)
		if strings.Contains(s, `"handler":"cache"`) {
			t.Errorf("%s route must not emit the cache handler\nfull: %s", name, s)
		}
		if strings.Contains(s, "public, max-age") {
			t.Errorf("%s route must not be publicly cacheable\nfull: %s", name, s)
		}
		if !strings.Contains(s, `"Cache-Control":["private, no-store"]`) {
			t.Errorf("%s route missing private/no-store\nfull: %s", name, s)
		}
	}
}

// A cache hit short-circuits the handler chain, so rate_limit must be emitted
// before the cache handler or hits would never count against the limit.
func TestBuildRouteRateLimitBeforeCache(t *testing.T) {
	r := Route{
		ID: "90", Hosts: []string{"rl.example.com"}, UpstreamIP: "10.0.0.9", UpstreamPort: 8080,
		CacheEnabled: true, CacheTTLSeconds: 30, CacheModuleAvailable: true, CachePublic: true,
		RateLimitEnabled: true, RateLimitModuleAvailable: true,
	}
	s := mustJSON(r)
	rl := strings.Index(s, `"handler":"rate_limit"`)
	c := strings.Index(s, `"handler":"cache"`)
	if rl == -1 || c == -1 {
		t.Fatalf("expected both rate_limit and cache handlers\nfull: %s", s)
	}
	if rl > c {
		t.Errorf("rate_limit must precede cache in the handler chain\nfull: %s", s)
	}
}

// An IP- or geo-restricted route may still use the node cache (Caddy enforces
// first) but must never be advertised as publicly cacheable.
func TestBuildRouteCachePrivateForRestrictedAudience(t *testing.T) {
	base := Route{
		ID: "89", Hosts: []string{"g.example.com"}, UpstreamIP: "10.0.0.9", UpstreamPort: 8080,
		CacheEnabled: true, CacheTTLSeconds: 30, CacheModuleAvailable: true,
		CachePublic: true,
	}
	acl := base
	acl.AccessBlockAll = true
	acl.AccessAllow = []string{"10.0.0.0/8"}
	blacklist := base
	blacklist.AccessDeny = []string{"203.0.113.0/24"}
	geo := base
	geo.GeoMode = "allow"
	geo.GeoCountries = "PL"
	geo.GeoModuleAvailable = true
	for name, r := range map[string]Route{"ip-allowlist": acl, "geo": geo, "ip-blacklist": blacklist} {
		s := mustJSON(r)
		if !strings.Contains(s, `"handler":"cache"`) {
			t.Errorf("%s route should still use the node cache\nfull: %s", name, s)
		}
		if !strings.Contains(s, `"Cache-Control":["private, max-age=30"]`) {
			t.Errorf("%s route must be private, not public\nfull: %s", name, s)
		}
	}
}

func TestForwardAuthRequestBuffersBounded(t *testing.T) {
	// Pre-auth buffering must be finite on all three forward_auth emitters.
	sso := Route{ID: "1", Hosts: []string{"s.example.com"}, UpstreamIP: "10.0.0.1", UpstreamPort: 80,
		SSOProviderURL: "https://sso.example.com"}
	portal := Route{ID: "2", Hosts: []string{"p.example.com"}, UpstreamIP: "10.0.0.1", UpstreamPort: 80,
		PortalProtect: true, PortalDial: "app:8080"}
	rbac := Route{ID: "3", Hosts: []string{"m.example.com"}, UpstreamIP: "10.0.0.1", UpstreamPort: 80,
		PanelBaseURL: "http://app:8080", MTLSPathRules: []MTLSPathRule{{PathPattern: "/*", RequiredRole: "admin"}}}
	want := `"request_buffers":10485760`
	for _, r := range []Route{sso, portal, rbac} {
		s := mustJSON(r)
		if strings.Contains(s, `"request_buffers":-1`) {
			t.Errorf("route %s still buffers unbounded pre-auth\nfull: %s", r.ID, s)
		}
		if !strings.Contains(s, want) {
			t.Errorf("route %s missing %s\nfull: %s", r.ID, want, s)
		}
	}
}

func TestBuildRoutePathPrefix(t *testing.T) {
	r := Route{ID: "1", Hosts: []string{"x.example.com"}, PathPrefix: "/api", UpstreamIP: "1.1.1.1", UpstreamPort: 8080}
	m := BuildRoute(r)
	b, _ := json.Marshal(m)
	if !strings.Contains(string(b), `"/api*"`) {
		t.Fatalf("expected path wildcard, got %s", string(b))
	}
}

func TestStoredPrefixReservesOnlyPortalPaths(t *testing.T) {
	r := Route{ID: "1", Hosts: []string{"x.example.com"}, PathPrefix: "/HPG", UpstreamIP: "10.0.0.9", UpstreamPort: 8080}
	s := mustJSON(r)
	for _, want := range []string{`"path":["/HPG*"]`, `"path":["/hpg-portal","/hpg-portal/*"]`, `"status_code":503`, `"10.0.0.9:8080"`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in %s", want, s)
		}
	}
	r.PathPrefix, r.PortalDial = "", "panel:8080"
	if !strings.Contains(mustJSON(r), `"path":["/hpg-portal/oauth/complete"]`) {
		t.Fatal("public catch-all lacks handoff guard")
	}
}

func TestBuildRouteLocationRules(t *testing.T) {
	r := Route{
		ID:           "21",
		Hosts:        []string{"x.example.com"},
		UpstreamIP:   "10.0.0.5",
		UpstreamPort: 8080,
		LocationRules: []LocationRule{
			{Path: "/private/*", Action: "block"},
			{Path: "/old/*", Action: "redirect", RedirectURL: "https://new.example.com{http.request.uri}"},
			{Path: "/api/*", Action: "proxy", UpstreamHost: "10.0.0.9", UpstreamPort: 9000, UpstreamScheme: "https"},
			{Path: "/app/*", Action: "rewrite", RewriteURI: "/index.php{http.request.uri}"},
		},
	}
	s := mustJSON(r)
	for _, want := range []string{
		`"path":["/private","/private/*"]`,
		`"status_code":403`,
		`"Location":["https://new.example.com{http.request.uri}"]`,
		`"path":["/api","/api/*"]`,
		`"10.0.0.9:9000"`,
		`"tls":{}`,
		`"handler":"rewrite"`,
		`"/index.php{http.request.uri}"`,
		`"10.0.0.5:8080"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("location rules missing %q\nfull: %s", want, s)
		}
	}
	if strings.Index(s, `"path":["/private","/private/*"]`) > strings.Index(s, `"path":["/api","/api/*"]`) {
		t.Errorf("location rule order changed\nfull: %s", s)
	}
}

func TestBuildRouteForceHTTPSWrapsInSubroute(t *testing.T) {
	r := Route{ID: "9", Hosts: []string{"z.example.com"}, UpstreamIP: "2.2.2.2", UpstreamPort: 1234, ForceHTTPS: true}
	m := BuildRoute(r)
	b, _ := json.Marshal(m)
	s := string(b)
	if !strings.Contains(s, `"handler":"subroute"`) {
		t.Fatalf("force_https should produce subroute, got %s", s)
	}
	if !strings.Contains(s, `"status_code":308`) {
		t.Fatalf("force_https should emit 308 redirect, got %s", s)
	}
}

func TestBuildNodeConfigKeepsAccessLogRotationsUncompressed(t *testing.T) {
	cfg := BuildNodeConfig(nil, NodeSettings{AccessLogURL: "https://panel.example/internal/access-log"})
	logs := cfg["logging"].(map[string]any)["logs"].(map[string]any)
	writer := logs["hpg_access"].(map[string]any)["writer"].(map[string]any)
	if writer["roll"] != true || writer["roll_compress"] != false {
		t.Fatalf("expected uncompressed access log rotations, got %v", writer)
	}
}

func TestBuildNodeConfigNeverEnablesH3(t *testing.T) {
	// HTTP/3 was removed: per-route toggle was a lie (Caddy v2 protocols
	// are server-wide) and QUIC fragments badly over WG. Verify no route
	// can re-introduce h3 even by setting the (now ignored) field.
	cfg := BuildNodeConfig([]Route{
		{ID: "1", Hosts: []string{"a.example.com"}, UpstreamIP: "1.1.1.1", UpstreamPort: 80, HTTP3: true},
	}, NodeSettings{ACMEEmail: "x@x"})
	if strings.Contains(jsonStr(cfg), `"h3"`) {
		t.Fatal("h3 must never appear in protocols")
	}
}

func TestWstunnelRateLimitByClientIP(t *testing.T) {
	for _, available := range []bool{false, true} {
		cfg := BuildNodeConfig(nil, NodeSettings{
			RateLimitModuleAvailable: true, // global fallback alone cannot enable WSS limiting
			WstunnelRateLimit:        available,
			WstunnelRoute:            &WstunnelRoute{NodeID: 7, Hostname: "wg.example.com", Port: 51823},
		})
		srv := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["srv0"].(map[string]any)
		route := srv["routes"].([]any)[0].(map[string]any)
		handlers := route["handle"].([]any)
		if available {
			limit := handlers[0].(map[string]any)
			if limit["handler"] != "rate_limit" {
				t.Fatalf("missing limiter before proxy: %v", handlers)
			}
			zone := limit["rate_limits"].(map[string]any)["hpg_wstunnel_7"].(map[string]any)
			if zone["key"] != "{http.vars.client_ip}" || zone["window"] != "3s" || zone["max_events"] != 30 {
				t.Fatalf("unexpected WSS limit: %v", zone)
			}
			handlers = handlers[1:]
		}
		if len(handlers) != 1 || handlers[0].(map[string]any)["handler"] != "reverse_proxy" {
			t.Fatalf("module available=%v: %v", available, handlers)
		}
	}
}

func TestBuildNodeConfigPrependsPanelRoute(t *testing.T) {
	panel := &Route{
		ID: "panel_self", Hosts: []string{"proxy.example.com"},
		UpstreamIP: "app", UpstreamPort: 8080, ForceHTTPS: true,
	}
	cfg := BuildNodeConfig([]Route{
		{ID: "1", Hosts: []string{"a.example.com"}, UpstreamIP: "1.1.1.1", UpstreamPort: 80},
	}, NodeSettings{ACMEEmail: "x@x", PanelRoute: panel})

	srv0 := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["srv0"].(map[string]any)
	routes := srv0["routes"].([]any)
	if len(routes) != 2 {
		t.Fatalf("expected 2 routes (panel + 1 app), got %d", len(routes))
	}
	first := jsonStr(routes[0])
	if !strings.Contains(first, `"route_panel_self"`) {
		t.Fatalf("panel route must come first, got %s", first)
	}
	if !strings.Contains(first, `"app:8080"`) {
		t.Fatalf("panel upstream must dial app:8080, got %s", first)
	}
}

func TestBuildNodeConfigNoPanelRouteWhenAbsent(t *testing.T) {
	cfg := BuildNodeConfig([]Route{
		{ID: "1", Hosts: []string{"a.example.com"}, UpstreamIP: "1.1.1.1", UpstreamPort: 80},
	}, NodeSettings{ACMEEmail: "x@x"})
	srv0 := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["srv0"].(map[string]any)
	if got := len(srv0["routes"].([]any)); got != 1 {
		t.Fatalf("expected 1 route, got %d", got)
	}
}

func jsonStr(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestBuildNodeConfigDualStack asserts that srv0 listens on both IPv4 and IPv6
// for ports 80 and 443. Caddy must accept connections on both families or
// nodes on IPv6-only networks (or dual-stack with separate sockets) go dark.
func TestBuildNodeConfigDualStack(t *testing.T) {
	cfg := BuildNodeConfig([]Route{
		{ID: "1", Hosts: []string{"a.example.com"}, UpstreamIP: "10.0.0.1", UpstreamPort: 8080},
	}, NodeSettings{ACMEEmail: "ops@example.com"})

	srv0 := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["srv0"].(map[string]any)
	listenRaw := srv0["listen"].([]string)
	want := map[string]bool{":80": false, ":443": false, "[::]:80": false, "[::]:443": false}
	for _, addr := range listenRaw {
		if _, ok := want[addr]; ok {
			want[addr] = true
		}
	}
	for addr, found := range want {
		if !found {
			t.Errorf("dual-stack: listen address %q missing; got %v", addr, listenRaw)
		}
	}
	// h1 + h2 only; no h3.
	s := jsonStr(srv0)
	if strings.Contains(s, `"h3"`) {
		t.Error("srv0 must not advertise h3")
	}
	if !strings.Contains(s, `"h1"`) || !strings.Contains(s, `"h2"`) {
		t.Errorf("srv0 must list h1 and h2 protocols\nfull: %s", s)
	}
}

// TestDialIPv6Bracketed verifies that a bare IPv6 upstream address is
// correctly bracketed in the Caddy config. Caddy (and Go's net package)
// require [addr]:port for IPv6 literals; bare addr:port is ambiguous.
func TestDialIPv6Bracketed(t *testing.T) {
	r := Route{
		ID:           "50",
		Hosts:        []string{"v6upstream.example.com"},
		UpstreamIP:   "2001:db8::beef",
		UpstreamPort: 8080,
	}
	s := mustJSON(r)
	want := `"[2001:db8::beef]:8080"`
	if !strings.Contains(s, want) {
		t.Errorf("IPv6 upstream must be bracketed as %s\nfull: %s", want, s)
	}
	// Ensure the unbracketed form is absent to catch a regression.
	if strings.Contains(s, `"2001:db8::beef:8080"`) {
		t.Errorf("unbracketed IPv6:port must not appear\nfull: %s", s)
	}
}

// TestDialIPv6BracketedMultiUpstream verifies IPv6 bracketing for the
// multi-upstream pool path (Upstreams slice).
func TestDialIPv6BracketedMultiUpstream(t *testing.T) {
	r := Route{
		ID:    "51",
		Hosts: []string{"pool.example.com"},
		Upstreams: []Upstream{
			{Host: "2001:db8::1", Port: 9000},
			{Host: "10.0.0.2", Port: 9000},
		},
		LBPolicy: "round_robin",
	}
	s := mustJSON(r)
	if !strings.Contains(s, `"[2001:db8::1]:9000"`) {
		t.Errorf("IPv6 pool upstream must be bracketed\nfull: %s", s)
	}
	// IPv4 must not gain brackets.
	if !strings.Contains(s, `"10.0.0.2:9000"`) {
		t.Errorf("IPv4 pool upstream must remain unbracketed\nfull: %s", s)
	}
}

// geoJSON marshals a geo block to a string for substring assertions.
func geoJSON(t *testing.T, r Route) string {
	t.Helper()
	m := buildGeoBlock(r)
	if m == nil {
		t.Fatal("expected geo block, got nil")
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// The block response body must match the chosen code (was hardcoded to
// "Forbidden"), and 444 must abort the connection rather than emit a body.
func TestGeoBlockResponse(t *testing.T) {
	if got := geoBlockResponse(Route{GeoResponseCode: 0}); got["status_code"] != 403 || got["body"] != "Forbidden\n" {
		t.Errorf("default: want 403/Forbidden, got %v", got)
	}
	if got := geoBlockResponse(Route{GeoResponseCode: 503}); got["status_code"] != 503 || got["body"] != "Service Unavailable\n" {
		t.Errorf("503: want Service Unavailable body, got %v", got)
	}
	got := geoBlockResponse(Route{GeoResponseCode: 444})
	if got["abort"] != true || got["status_code"] != nil || got["body"] != nil {
		t.Errorf("444: want connection abort with no body/status, got %v", got)
	}
}

// Redirect action must emit a 302 with a Location header (and override the
// status code), so blocked visitors are sent elsewhere instead of an error.
func TestGeoBlockResponseRedirect(t *testing.T) {
	got := geoBlockResponse(Route{GeoBlockAction: "redirect", GeoRedirectURL: "https://example.com/blocked", GeoResponseCode: 403})
	if got["status_code"] != 302 {
		t.Errorf("redirect must be 302, got %v", got["status_code"])
	}
	hdr, _ := got["headers"].(map[string]any)
	loc, _ := hdr["Location"].([]string)
	if len(loc) != 1 || loc[0] != "https://example.com/blocked" {
		t.Errorf("redirect Location wrong: %v", hdr)
	}
}

// Page action must serve a branded HTML body carrying the client's title.
func TestGeoBlockResponsePage(t *testing.T) {
	got := geoBlockResponse(Route{GeoBlockAction: "page", GeoBlockTitle: "Region blocked", GeoBlockMessage: "Sorry", GeoResponseCode: 403})
	body, _ := got["body"].(string)
	if !strings.Contains(body, "Region blocked") || !strings.Contains(body, "<!doctype html>") {
		t.Errorf("page action must render branded HTML with the title, got %q", body)
	}
}

// Deny mode must wrap the matcher in `not` so the terminal-deny fires for the
// listed country - not for everyone except it (the previously inverted bug).
func TestBuildGeoBlockDenyNotInverted(t *testing.T) {
	s := geoJSON(t, Route{GeoMode: "deny", GeoCountries: "PL", GeoModuleAvailable: true})
	if !strings.Contains(s, `"not"`) {
		t.Errorf("deny mode must wrap matcher in not\nfull: %s", s)
	}
	if !strings.Contains(s, `"deny_countries"`) || !strings.Contains(s, `"PL"`) {
		t.Errorf("missing deny_countries PL\nfull: %s", s)
	}
	if strings.Contains(s, "continents") {
		t.Errorf("must never emit *_continents key (rejects Caddy /load)\nfull: %s", s)
	}
}

// Continents are expanded panel-side to member ISO country codes; the unknown
// *_continents matcher key must never be emitted.
func TestBuildGeoBlockContinentExpands(t *testing.T) {
	s := geoJSON(t, Route{GeoMode: "deny", GeoContinents: "EU", GeoModuleAvailable: true})
	for _, cc := range []string{"PL", "DE", "FR"} {
		if !strings.Contains(s, `"`+cc+`"`) {
			t.Errorf("continent EU should expand to %s\nfull: %s", cc, s)
		}
	}
	if strings.Contains(s, "continents") {
		t.Errorf("must never emit *_continents key\nfull: %s", s)
	}
}

// An allow-listed IP/CIDR must bypass the country block in deny mode.
func TestBuildGeoBlockAllowCIDRBypass(t *testing.T) {
	s := geoJSON(t, Route{GeoMode: "deny", GeoCountries: "PL", GeoAllowCIDRs: "1.2.3.4", GeoModuleAvailable: true})
	if !strings.Contains(s, "client_ip") || !strings.Contains(s, "1.2.3.4") {
		t.Errorf("allow CIDR must add a client_ip bypass\nfull: %s", s)
	}
}

func TestStoredCIDRRanges(t *testing.T) {
	r := Route{
		AccessDeny:       []string{"10.0.0.0/08"},
		AccessBlockAll:   true,
		AccessAllow:      []string{"192.0.2.0/024"},
		MaintenanceMode:  true,
		MaintenanceAllow: []string{"203.0.113.1/032"},
		GeoBlockCIDRs:    "2001:db8::/032\r\n198.51.100.1",
		GeoAllowCIDRs:    "bad,172.16.0.0/012",
		GeoMode:          "deny",
		GeoCountries:     "PL",
		GeoFailClosed:    true,
	}
	s := mustJSON(r)
	for _, want := range []string{"10.0.0.0/8", "192.0.2.0/24", "203.0.113.1/32", "2001:db8::/32", "198.51.100.1", "172.16.0.0/12"} {
		if !strings.Contains(s, want) || strings.Contains(s, `"bad"`) {
			t.Errorf("invalid ranges, expected %q: %s", want, s)
		}
	}
	if r.AccessDeny[0] != "10.0.0.0/08" {
		t.Error("render mutated the input")
	}
	for _, bad := range []Route{
		{AccessDeny: []string{"10.0.0.0/8", "bad"}},
		{GeoBlockCIDRs: "10.0.0.0/8\nbad"},
	} {
		if got := mustJSON(bad); !strings.Contains(got, "X-Hpg-Quarantine") || strings.Contains(got, "reverse_proxy") {
			t.Errorf("invalid block must quarantine the route: %s", got)
		}
	}
}

// TestBuildMTLSRBAC_CarriesNodeToken proves the forward_auth subrequest carries
// the panel-issued (node, route) check token, so the panel can refuse RBAC
// checks from anything but the node the route is placed on (MTLS-01).
func TestBuildMTLSRBAC_CarriesNodeToken(t *testing.T) {
	r := Route{
		ID:            "42",
		PanelBaseURL:  "http://app:8080",
		MTLSPathRules: []MTLSPathRule{{PathPattern: "/*", RequiredRole: "admin"}},
		RBACNodeID:    3,
		RBACToken:     "tok-abc",
	}
	blob, err := json.Marshal(buildMTLSRBAC(r))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	js := string(blob)
	for _, want := range []string{`"X-Hpg-Rbac-Token":["tok-abc"]`, `"X-Hpg-Node":["3"]`} {
		if !strings.Contains(js, want) {
			t.Errorf("rbac handler missing %s in %s", want, js)
		}
	}

	// No token issued (key unset): headers must be absent, not empty.
	r.RBACToken, r.RBACNodeID = "", 0
	blob, _ = json.Marshal(buildMTLSRBAC(r))
	if strings.Contains(string(blob), "X-Hpg-Rbac-Token") {
		t.Error("token header emitted without a token")
	}
}

func TestStoredSSOHostScope(t *testing.T) {
	r := Route{Hosts: []string{"app.example", "alias.example"}, SSOProviderURL: "https://sso.example",
		SSOHosts: []string{"alias.example", "xn--z.example.com"}}
	if s := mustJSON(r); strings.Count(s, `"host":[`) != 1 || !strings.Contains(s, "/outpost.goauthentik.io/auth/caddy") {
		t.Errorf("invalid scope should gate both hosts: %s", s)
	}
	r.SSOHosts = []string{"alias.example", "ALIAS.example"}
	if s := mustJSON(r); !strings.Contains(s, `"host":["alias.example"]`) {
		t.Errorf("valid scope missing: %s", s)
	}
}

// TestSSOPermissiveModeIgnoresSecFetchDest is the regression for HPG-SEC-003:
// permissive/document-only SSO used to skip the auth gate for any GET/HEAD
// whose Sec-Fetch-Dest claimed a subresource kind - entirely client-supplied,
// so a plain curl GET to a sensitive page could dodge auth by setting the
// header. The matcher must never reference it.
func TestSSOPermissiveModeIgnoresSecFetchDest(t *testing.T) {
	r := Route{
		ID: "60", Hosts: []string{"perm.example.com"}, UpstreamIP: "10.0.0.1", UpstreamPort: 80,
		SSOProviderURL: "https://sso.example.com", SSOStrictMode: false,
	}
	s := mustJSON(r)
	if strings.Contains(s, "Sec-Fetch-Dest") {
		t.Errorf("permissive-mode matcher must not key off client-supplied Sec-Fetch-Dest\nfull: %s", s)
	}
	// The static-asset path exclusion must still be present (unrelated skip).
	if !strings.Contains(s, `"*.js"`) {
		t.Errorf("permissive-mode matcher lost its static-asset exclusion\nfull: %s", s)
	}
}

func TestBuildRouteReservesForwardedFor(t *testing.T) {
	s := mustJSON(Route{
		ID: "1", Hosts: []string{"tenant.example.com"}, UpstreamIP: "10.0.0.1", UpstreamPort: 80,
		Headers: map[string]string{
			"x-Forwarded-FOR":     "client",
			"{http.request.host}": "dynamic",
			"X-Forwarded-Host":    "{http.request.host}",
		},
	})
	if strings.Contains(strings.ToLower(s), "x-forwarded-for") || strings.Contains(s, "dynamic") ||
		!strings.Contains(s, `"X-Forwarded-Host":["{http.request.host}"]`) {
		t.Errorf("unexpected upstream headers: %s", s)
	}
}

// TestSSOStrictModeGatesAllMethods: strict mode's forward-auth subroute must
// carry no "match" restriction at all - every method, every path.
func TestSSOStrictModeGatesAllMethods(t *testing.T) {
	r := Route{
		ID: "61", Hosts: []string{"strict.example.com"}, UpstreamIP: "10.0.0.1", UpstreamPort: 80,
		SSOProviderURL: "https://sso.example.com", SSOStrictMode: true,
	}
	s := mustJSON(r)
	if strings.Contains(s, `"method":["GET","HEAD"]`) {
		t.Errorf("strict mode must not restrict to GET/HEAD\nfull: %s", s)
	}
}

// TestPanelSelfRouteStripsSpoofableRealIPHeaders is the regression for
// HPG-SEC-005: the panel self-route is reached over the trusted docker
// bridge, so an inbound client-set True-Client-IP / X-Real-IP would ride
// straight through to the panel unless Caddy strips and re-stamps them.
func TestPanelSelfRouteStripsSpoofableRealIPHeaders(t *testing.T) {
	panel := Route{
		ID: "panel_self", Hosts: []string{"proxy.example.com"}, UpstreamIP: "app", UpstreamPort: 8080,
		IsPanelSelfRoute: true,
	}
	s := mustJSON(panel)
	if !strings.Contains(s, `"delete":["True-Client-IP","X-Real-IP"]`) {
		t.Errorf("panel self-route must delete both spoofable headers\nfull: %s", s)
	}
	if !strings.Contains(s, `"X-Real-IP":["{http.vars.client_ip}"]`) {
		t.Errorf("panel self-route must re-stamp X-Real-IP from Caddy's own client_ip\nfull: %s", s)
	}

	// A normal tenant route must be unaffected - no header strip/stamp at all.
	tenant := Route{ID: "1", Hosts: []string{"tenant.example.com"}, UpstreamIP: "10.0.0.1", UpstreamPort: 80}
	if s := mustJSON(tenant); strings.Contains(s, "True-Client-IP") || strings.Contains(s, "X-Real-IP") {
		t.Errorf("non-panel route must not touch real-IP headers\nfull: %s", s)
	}
}
