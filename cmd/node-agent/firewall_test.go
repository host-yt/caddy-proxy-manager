package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The table replacement must be one nft transaction: a separate delete left
// tunnel peers unfiltered until (and, on failure, after) the rebuild.
func TestEnsureFirewallReplacesTableInOneTransaction(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	t.Setenv("HPG_TEST_NFT_CALLS", calls)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	stub := "#!/bin/sh\n{ echo \"ARGS $*\"; cat; } >> \"$HPG_TEST_NFT_CALLS\"\necho rejected >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	c := config{Interface: "wg-tun0", ListenPort: "51821", TunnelTransport: "udp"}
	if err := ensureFirewall(t.Context(), testLogger(), c, false); err == nil {
		t.Fatal("expected the stubbed nft failure to be returned")
	}
	got, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(got), "ARGS "); n != 1 {
		t.Fatalf("nft invoked %d times, want exactly one batch:\n%s", n, got)
	}
	if !strings.Contains(string(got), "ARGS -f -\n\nadd table inet hpg_tunnel\ndelete table inet hpg_tunnel\nadd table inet hpg_tunnel\n") {
		t.Fatalf("batch does not replace the table atomically:\n%s", got)
	}
}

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
