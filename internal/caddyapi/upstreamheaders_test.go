package caddyapi

import (
	"regexp"
	"slices"
	"testing"
)

// appProxies walks an emitted route and returns every reverse_proxy that is
// not the portal verifier/passthrough (those dial PortalDial).
func appProxies(v any, portalDial string) []map[string]any {
	var out []map[string]any
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			out = append(out, appProxies(item, portalDial)...)
		}
	case map[string]any:
		if v["handler"] == "reverse_proxy" {
			ups, _ := v["upstreams"].([]any)
			if len(ups) > 0 && ups[0].(map[string]any)["dial"] == portalDial {
				return nil
			}
			return []map[string]any{v}
		}
		for _, item := range v {
			out = append(out, appProxies(item, portalDial)...)
		}
	}
	return out
}

func requestOps(rp map[string]any) map[string]any {
	h, _ := rp["headers"].(map[string]any)
	req, _ := h["request"].(map[string]any)
	return req
}

// The portal session cookie is a bearer for every route granted to the user;
// no application backend (primary, pool or location) nor the tenant's SSO
// provider (outpost passthrough and forward-auth check) may receive it, while
// the portal verifier keeps it and unrelated cookies survive.
func TestPortalCookieNeverReachesApplicationBackends(t *testing.T) {
	r := Route{
		ID: "55", Hosts: []string{"p.example.com"}, UpstreamIP: "10.0.0.9", UpstreamPort: 8080,
		PortalProtect: true, PortalDial: "panel:8080", SSOProviderURL: "https://sso.example.com",
		Upstreams:     []Upstream{{Host: "10.0.0.10", Port: 8080}},
		LocationRules: []LocationRule{{Path: "/api/*", UpstreamHost: "10.0.0.12", UpstreamPort: 8080}},
	}
	proxies := appProxies(BuildRoute(r)["handle"], r.PortalDial)
	if len(proxies) != 4 {
		t.Fatalf("want the SSO outpost + check, pool and location proxies, got %d", len(proxies))
	}
	cases := map[string]string{
		`hpg_portal="first"; hpg_portal=dup; app="a b"; hpg_portal = mid; theme=dark; hpg_portal=last`: `app="a b"; theme=dark`,
		`hpg_portal=only`: "",
		`hpg_portal_csrf=keep; other=hpg_portal=keep`: `hpg_portal_csrf=keep; other=hpg_portal=keep`,
	}
	for _, rp := range proxies {
		repl, _ := requestOps(rp)["replace"].(map[string]any)
		ops, _ := repl["Cookie"].([]any)
		if len(ops) == 0 {
			t.Fatalf("application proxy forwards the portal cookie: %v", rp)
		}
		for in, want := range cases {
			got := in
			for _, op := range ops {
				got = regexp.MustCompile(op.(map[string]any)["search_regexp"].(string)).ReplaceAllString(got, "")
			}
			if got != want {
				t.Errorf("Cookie %q became %q, want %q", in, got, want)
			}
		}
	}

	self := Route{ID: "1", Hosts: []string{"panel.example.com"}, UpstreamIP: "app", UpstreamPort: 8080, IsPanelSelfRoute: true}
	for _, rp := range appProxies(BuildRoute(self)["handle"], "") {
		if repl, _ := requestOps(rp)["replace"].(map[string]any); repl["Cookie"] != nil {
			t.Error("the panel's own route must keep its portal cookie")
		}
	}
}

// The External gate bearer authenticates the caller to the node; a location
// proxy or the SSO provider is a backend like the primary and must not
// receive it either.
func TestExternalBearerStrippedOnEveryBackend(t *testing.T) {
	r := Route{
		ID: "9", Hosts: []string{"e.example.com"}, UpstreamIP: "origin.example.com", UpstreamPort: 443,
		UpstreamScheme: "https", External: true, ProxySecret: "s3cret", SSOProviderURL: "https://sso.example.com",
		LocationRules: []LocationRule{{Path: "/aux/*", UpstreamHost: "aux.example.com", UpstreamPort: 443, UpstreamScheme: "https"}},
	}
	proxies := appProxies(BuildRoute(r)["handle"], "")
	if len(proxies) != 4 {
		t.Fatalf("want SSO outpost + check, primary and location proxies, got %d", len(proxies))
	}
	for _, rp := range proxies {
		del, _ := requestOps(rp)["delete"].([]string)
		if !slices.Contains(del, "Authorization") {
			t.Errorf("proxy forwards the gate bearer: %v", rp)
		}
	}
}
