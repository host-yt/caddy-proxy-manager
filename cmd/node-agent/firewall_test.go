package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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

func TestOptionalNftFailurePreservesIsolation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("TEST_DIR", dir)
	t.Setenv("HPG_WSTUNNEL_ALLOW_CIDR", "172.18.0.0/16")
	stub := `#!/bin/sh
[ "$*" = "-f -" ] || exit 1
if [ ! -f "$TEST_DIR/first" ]; then
  /bin/cat > "$TEST_DIR/first"
  exit 0
fi
/bin/cat >> "$TEST_DIR/second"
exit 1
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	c := config{Interface: "wg-tun0", ListenPort: "51821", TunnelTransport: "auto", WstunnelPort: 51823}
	if err := ensureFirewall(t.Context(), testLogger(), c, false); err != nil {
		t.Fatalf("optional transaction blocked isolation: %v", err)
	}
	first, err := os.ReadFile(filepath.Join(dir, "first"))
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{`forward iifname "wg-tun0" drop`, `input iifname "wg-tun0" drop`, "tcp dport 51823 ip saddr !="} {
		if !strings.Contains(string(first), rule) {
			t.Errorf("missing isolation rule %q", rule)
		}
	}
	if strings.Contains(string(first), "meter ") || strings.Contains(string(first), "mangle_fwd") {
		t.Fatalf("optional rules in first transaction: %s", first)
	}
	second, err := os.ReadFile(filepath.Join(dir, "second"))
	if err != nil || string(second) != tunnelOptionalNftScript("hpg_tunnel", "wg-tun0", "51821") ||
		strings.Contains(string(second), "delete table") || !strings.Contains(string(second), "maxseg") {
		t.Fatalf("unexpected second transaction: %s (%v)", second, err)
	}
}

func TestTunnelMeterSkipsLoopback(t *testing.T) {
	script := tunnelOptionalNftScript("hpg_tunnel", "wg-tun0", "51821")
	if !strings.Contains(script, `input iifname != "lo" udp dport 51821 ct state new meter hpg_tun_new { ip saddr limit rate over 10/second burst 30 packets } drop`) {
		t.Fatal("expected per-source metering only for direct UDP")
	}
}

func TestReconcileRequiresTunnelIsolation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("HPG_REQUIRE_NFTABLES", "0")
	t.Setenv("HPG_ALLOW_UNFILTERED_TUNNELS", "")
	t.Setenv("TEST_DIR", dir)
	for name, stub := range map[string]string{
		"nft": `case "$*" in
  "-f -") /bin/cat >/dev/null; exit "$NFT_RESULT" ;;
  "list table inet hpg_tunnel") echo "$NFT_TABLE" ;;
  *) exit 1 ;;
esac`,
		"wg": `if [ "$1" = syncconf ]; then
  /bin/cat "$3" > "$TEST_DIR/applied"
fi`,
		"ip": `echo "$*" >> "$TEST_DIR/link"
if [ "$*" = "link set dev wg-tun0 down" ]; then exit "$DOWN_RESULT"; fi`,
		"sysctl": "exit 0",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+stub+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const installed = `table inet hpg_tunnel {
	set hpg_tun_new {
		type ipv4_addr
		size 65535
		flags dynamic
	}
	chain forward {
		type filter hook forward priority filter - 10; policy accept;
		ct state established,related accept
		iifname "wg-tun0" drop comment "forward"
	}
	chain input {
		type filter hook input priority filter; policy accept;
		udp dport 51821 iifname != "lo" ct state new add @hpg_tun_new { ip saddr limit rate over 20/second burst 50 packets } drop
		iifname "wg-tun0" ct state established,related accept
		iifname "wg-tun0" icmp type echo-request accept
		iifname "wg-tun0" drop comment "input"
	}
}`
	var pulls atomic.Int32
	stats := make(chan struct{}, 1)
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/node/wg/peers":
			pulls.Add(1)
			_ = json.NewEncoder(w).Encode(peerReply(testPub, "100.96.0.4/32", ""))
		case "/api/node/wg/stats":
			stats <- struct{}{}
		default:
			http.NotFound(w, r)
		}
	}))
	defer panel.Close()
	c := config{PanelURL: panel.URL, Interface: "wg-tun0", ListenPort: "51821", PrivateKey: testPub, TunnelTransport: "udp"}
	ready := false
	t.Setenv("DOWN_RESULT", "0")
	linkPath := filepath.Join(dir, "link")
	poll := func(result, table string, wantPeers bool) {
		t.Helper()
		t.Setenv("NFT_RESULT", result)
		t.Setenv("NFT_TABLE", table)
		path := filepath.Join(dir, "applied")
		for _, file := range []string{path, linkPath} {
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		before := pulls.Load()
		wasReady := ready
		ready = reconcile(t.Context(), testLogger(), c, false, ready, func(err error) {
			if (err != nil) != (result == "1") {
				t.Errorf("WSS firewall error = %v, nft result %s", err, result)
			}
		})
		select {
		case <-stats:
		case <-time.After(5 * time.Second):
			t.Fatal("missing node diagnostics")
		}
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		link, err := os.ReadFile(linkPath)
		if err != nil {
			t.Fatal(err)
		}
		wantDown := !wantPeers
		if strings.Contains(string(link), "link set dev wg-tun0 down") != wantDown ||
			strings.Contains(string(link), "link set wg-tun0 up") != (wantPeers && !wasReady) {
			t.Fatalf("wasReady=%v wantPeers=%v link calls: %s", wasReady, wantPeers, link)
		}
		if !wantPeers {
			want := ""
			if os.Getenv("DOWN_RESULT") == "1" {
				want = "[Interface]\n"
			}
			if string(body) != want {
				t.Fatalf("suspension syncconf = %q, want %q", body, want)
			}
		}
		if ready != wantPeers || (pulls.Load() > before) != wantPeers || strings.Contains(string(body), "[Peer]") != wantPeers {
			t.Fatalf("want peers=%v, ready=%v, config=%s", wantPeers, ready, body)
		}
		if (health.get().LastSetupError != "") != (result == "1") {
			t.Errorf("unexpected diagnostics after nft result %s", result)
		}
	}
	poll("1", "", false)
	poll("0", "", true)
	poll("1", installed, true)
	// Older nft prints an inline meter without a set. A host without
	// meter support has just the first transaction's isolation rules.
	_, chains, _ := strings.Cut(installed, "\n\t}\n")
	withoutSet := "table inet hpg_tunnel {\n" + chains
	beforeMeter, rest, _ := strings.Cut(withoutSet, "\t\tudp dport ")
	_, afterMeter, _ := strings.Cut(rest, "\n")
	const oldMeter = `		iifname != "lo" udp dport 51821 ct state new meter hpg_tun_new { ip saddr limit rate over 10/second burst 30 packets } drop`
	poll("1", beforeMeter+oldMeter+"\n"+afterMeter, true)
	poll("1", beforeMeter+afterMeter, true)
	poll("1", strings.Replace(installed, " } drop", " } accept", 1), false)
	poll("1", strings.Replace(installed, "chain forward", "flags dormant\nchain forward", 1), false)
	poll("1", strings.Replace(installed, "hook input", "hook output", 1), false)
	poll("1", strings.Replace(installed, "wg-tun0", "wg-other", 1), false)
	poll("1", strings.Replace(installed, "ct state established,related accept", "accept", 1), false)
	poll("0", "", true)
	t.Setenv("DOWN_RESULT", "1")
	poll("1", "", false)
	t.Setenv("DOWN_RESULT", "0")
	poll("0", "", true)
	t.Setenv("HPG_ALLOW_UNFILTERED_TUNNELS", "1")
	poll("1", "", true)
}

func TestCancelledReconcileKeepsRunningTunnel(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("TEST_DIR", dir)
	for _, name := range []string{"nft", "ip", "wg"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho called >> \"$TEST_DIR/calls\"\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !reconcile(ctx, testLogger(), config{Interface: "wg-tun0"}, false, true, func(error) {
		t.Fatal("cancellation changed WSS state")
	}) {
		t.Fatal("cancellation suspended the tunnel")
	}
	if _, err := os.Stat(filepath.Join(dir, "calls")); !os.IsNotExist(err) {
		t.Fatal("cancelled reconcile ran a command")
	}
}

// Peers may only answer node-initiated flows: no rule may accept a new flow
// entering from the tunnel, and both hooks must end tunnel ingress in a drop.
func TestTunnelFirewallBlocksPeerInitiatedFlows(t *testing.T) {
	script := tunnelNftScript("hpg_tunnel", "wg-tun0")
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
