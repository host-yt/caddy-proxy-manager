package caddyapi

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPortalIdentityHeadersComeFromVerifier(t *testing.T) {
	out, err := json.Marshal(buildPortalForwardAuth(Route{ID: "1", PortalDial: "app:8080"}))
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	strip := strings.Index(got, `"delete":["X-Forwarded-User","X-Forwarded-Email"]`)
	verify := strings.Index(got, "/hpg-portal/verify")
	if strip < 0 || strip > verify {
		t.Fatalf("client identity headers not stripped before the gate: %s", got)
	}
	for _, h := range []string{"X-Forwarded-User", "X-Forwarded-Email"} {
		if !strings.Contains(got, "{http.reverse_proxy.header."+h+"}") {
			t.Fatalf("%s not copied from the verifier: %s", h, got)
		}
	}
}

func TestPathRulesWithoutVerifierDeny(t *testing.T) {
	out, err := json.Marshal(BuildRoute(Route{ID: "1", Hosts: []string{"a.example"}, UpstreamIP: "10.0.0.2", UpstreamPort: 80,
		MTLSPathRules: []MTLSPathRule{{PathPattern: "/admin/*", RequiredRole: "admin"}}}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "reverse_proxy") || !strings.Contains(string(out), "503") {
		t.Fatalf("route served without its path rules: %s", out)
	}
}
