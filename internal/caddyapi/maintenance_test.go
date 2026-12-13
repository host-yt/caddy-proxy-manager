package caddyapi

import (
	"encoding/json"
	"strings"
	"testing"
)

// maintenanceBranches returns the allow-listed chain and the fallback of a
// maintenance route with a non-empty MaintenanceAllow.
func maintenanceBranches(t *testing.T, r Route) (exempt []any, fallback []any) {
	t.Helper()
	h := BuildRoute(r)["handle"].([]any)
	if len(h) != 1 {
		t.Fatalf("want one maintenance subroute, got %d handlers", len(h))
	}
	routes := h[0].(map[string]any)["routes"].([]any)
	if len(routes) != 2 {
		t.Fatalf("want exemption + fallback, got %v", routes)
	}
	return routes[0].(map[string]any)["handle"].([]any), routes[1].(map[string]any)["handle"].([]any)
}

// An allow-listed address skips only the maintenance page: the route's auth
// gate, ACL and location rules still run in front of the backend.
func TestMaintenanceExemptionKeepsRouteControls(t *testing.T) {
	r := Route{
		ID: "7", Hosts: []string{"app.example.com"},
		UpstreamIP: "10.0.0.9", UpstreamPort: 8080,
		Upstreams:     []Upstream{{Host: "10.0.0.10", Port: 8080}},
		BasicAuthUser: "u", BasicAuthBcrypt: "$2a$10$hash",
		AccessDeny:      []string{"192.0.2.9"},
		LocationRules:   []LocationRule{{Path: "/admin/*", Action: "block"}},
		MaintenanceMode: true, MaintenanceAllow: []string{"192.0.2.0/24"},
	}
	exempt, fallback := maintenanceBranches(t, r)
	regular := r
	regular.MaintenanceMode = false
	want, _ := json.Marshal(BuildRoute(regular)["handle"])
	got, _ := json.Marshal(exempt)
	if string(got) != string(want) {
		t.Fatalf("exempt chain must equal the regular chain\n got: %s\nwant: %s", got, want)
	}
	for _, needle := range []string{`"handler":"authentication"`, `"192.0.2.9"`, `"/admin/*"`, `"dial":"10.0.0.10:8080"`} {
		if !strings.Contains(string(got), needle) {
			t.Errorf("exempt chain missing %s: %s", needle, got)
		}
	}
	// The pool, not the unscreened primary, is what an exempt client reaches.
	if strings.Contains(string(got), `"dial":"10.0.0.9:8080"`) {
		t.Errorf("exempt chain dials the primary instead of the pool: %s", got)
	}
	fb, _ := json.Marshal(fallback)
	if strings.Contains(string(fb), "reverse_proxy") || !strings.Contains(string(fb), `"status_code":503`) {
		t.Errorf("fallback must be the maintenance page only: %s", fb)
	}
}

// A redirect has no backend: in maintenance the exemption redirects, it never
// proxies to the stored (unscreened) upstream.
func TestRedirectMaintenanceNeverProxies(t *testing.T) {
	r := Route{
		ID: "42", Hosts: []string{"redirect.example.com"},
		Kind: "redirect", RedirectURL: "https://example.com/",
		UpstreamIP: "0.0.0.0", UpstreamPort: 2019,
		MaintenanceMode: true, MaintenanceAllow: []string{"192.0.2.0/24"},
	}
	s := mustJSON(r)
	if strings.Contains(s, "reverse_proxy") || strings.Contains(s, "2019") {
		t.Fatalf("redirect in maintenance must not proxy: %s", s)
	}
	if !strings.Contains(s, `"Location":["https://example.com/"]`) {
		t.Fatalf("exempt client should get the redirect: %s", s)
	}
}

// No allow-list: the whole route is the maintenance page.
func TestMaintenanceWithoutAllowIsPageOnly(t *testing.T) {
	r := Route{ID: "8", Hosts: []string{"m.example.com"}, UpstreamIP: "10.0.0.9", UpstreamPort: 80,
		BasicAuthUser: "u", BasicAuthBcrypt: "$2a$10$hash", MaintenanceMode: true}
	h := BuildRoute(r)["handle"].([]any)
	if len(h) != 1 || h[0].(map[string]any)["status_code"] != 503 {
		t.Fatalf("want only the 503 page, got %v", h)
	}
}
