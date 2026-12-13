package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Peers may only answer node-initiated flows: no rule may accept a new flow
// entering from the tunnel, and both hooks must end tunnel ingress in a drop.
func TestTunnelFirewallBlocksPeerInitiatedFlows(t *testing.T) {
	script := tunnelNftScript("hpg_tunnel", "wg-tun0", "51821")
	for _, line := range strings.Split(script, "\n") {
		if strings.Contains(line, `iifname "wg-tun0"`) && strings.Contains(line, "accept") &&
			!strings.Contains(line, "established,related") && !strings.Contains(line, "echo-request") {
			t.Errorf("tunnel ingress accepted without conntrack state: %s", line)
		}
	}
	for _, want := range []string{
		`forward iifname "wg-tun0" drop`,
		`input iifname "wg-tun0" drop`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, r := range dockerUserTunnelRules("wg-tun0") {
		joined := strings.Join(r, " ")
		if strings.Contains(joined, "-i wg-tun0") && !strings.Contains(joined, "RELATED,ESTABLISHED") {
			t.Errorf("DOCKER-USER admits new tunnel flows: %s", joined)
		}
	}
}

// A failed update must never be preceded or followed by a standalone deletion.
func TestEnsureFirewallSubmitsSingleTransaction(t *testing.T) {
	dir := t.TempDir()
	capture := filepath.Join(dir, "calls")
	t.Setenv("HPG_TEST_NFT_CALLS", capture)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	stub := `#!/bin/sh
{
	printf '%s\n' "$*"
	cat
} >> "$HPG_TEST_NFT_CALLS"
echo "batch rejected" >&2
exit 1
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	c := config{Interface: "wg-tun0", ListenPort: "51821", TunnelTransport: "udp"}
	if err := ensureFirewall(t.Context(), testLogger(), c, false); err == nil || !strings.Contains(err.Error(), "batch rejected") {
		t.Fatalf("expected nft batch error, got %v", err)
	}
	calls, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	want := "-f -\n" + tunnelNftScript("hpg_tunnel", c.Interface, c.ListenPort)
	if string(calls) != want {
		t.Fatalf("expected one nft invocation with the complete batch, got %q", calls)
	}
	if !strings.Contains(string(calls), "delete table inet hpg_tunnel\n") {
		t.Fatal("replacement batch must remove the old table and meter")
	}
}
