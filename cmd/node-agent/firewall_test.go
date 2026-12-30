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
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte(testPub), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, stub := range map[string]string{
		"nft": `case "$*" in
  "-f -") /bin/cat >/dev/null; exit "$NFT_RESULT" ;;
  "list table inet hpg_tunnel") echo "$NFT_TABLE" ;;
  *) exit 1 ;;
esac`,
		"wg": `case "$*" in
  "show wg-tun0 public-key") /bin/cat "$TEST_DIR/key" ;;
  pubkey) /bin/cat ;;
esac
if [ "$1" = syncconf ]; then
  if [ "$SYNC_RESULT" = 1 ]; then exit 1; fi
  /bin/cat "$3" > "$TEST_DIR/applied"
  key='(none)'
  while read -r field sep value; do
    if [ "$field" = PrivateKey ]; then key=$value; fi
  done < "$3"
  echo "$key" > "$TEST_DIR/key"
fi`,
		"ip": `echo "$*" >> "$TEST_DIR/link"
if [ "$*" = "-j -d link show" ]; then echo '[{"ifname":"wg-tun0","linkinfo":{"info_kind":"wireguard"}}]'; fi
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
	var failPull, replaceLink atomic.Bool
	stats := make(chan struct{}, 1)
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/node/wg/peers":
			pulls.Add(1)
			if failPull.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if replaceLink.Load() {
				if err := os.WriteFile(key, []byte(otherPub), 0o600); err != nil {
					t.Error(err)
				}
			}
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
	t.Setenv("SYNC_RESULT", "0")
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
				want = "[Interface]\nListenPort = " + c.ListenPort + "\nPrivateKey = " + c.PrivateKey + "\n\n"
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
	// Taking the interface down failed, so suspension cleared all peers.
	// Restoring the firewall alone cannot make this tunnel ready.
	t.Setenv("NFT_RESULT", "0")
	failedRefresh := func() {
		t.Helper()
		before := pulls.Load()
		got := reconcile(t.Context(), testLogger(), c, false, ready, func(error) {})
		if got != ready || pulls.Load() != before+1 {
			t.Fatalf("failed refresh changed readiness from %v to %v or skipped peer fetch", ready, got)
		}
	}
	failPull.Store(true)
	failedRefresh()
	failPull.Store(false)
	t.Setenv("SYNC_RESULT", "1")
	failedRefresh()
	t.Setenv("SYNC_RESULT", "0")
	poll("0", "", true)
	failPull.Store(true)
	failedRefresh() // Previously synced peers are still available.
	failPull.Store(false)
	t.Setenv("HPG_ALLOW_UNFILTERED_TUNNELS", "1")
	poll("1", "", true)

	t.Setenv("NFT_RESULT", "0")
	replaceLink.Store(true)
	if reconcile(t.Context(), testLogger(), c, false, ready, func(error) {}) {
		t.Fatal("replacement during peer fetch left the tunnel ready")
	}
	if got, err := os.ReadFile(key); err != nil || string(got) != otherPub {
		t.Fatalf("replacement key after peer fetch = %q, err=%v", got, err)
	}
}

func TestSuspensionRequiresOwnedWireGuardLink(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("TEST_DIR", dir)
	for name, stub := range map[string]string{
		"ip": `if [ "$1 $2" = "link show" ]; then exit 0; fi
if [ "$*" = "-j -d link show" ]; then
  echo '[{"ifname":"eth0"},{"ifname":"wg0","linkinfo":{"info_kind":"wireguard"}}]'
else
  echo "$*" >> "$TEST_DIR/changes"
fi`,
		"nft": `echo "$*" >> "$TEST_DIR/changes"`,
		"wg": `case "$*" in
  "show eth0 public-key") echo "` + testPub + `" ;;
  "show wg0 public-key") echo AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= ;;
  pubkey) echo "` + testPub + `" ;;
  *) echo "$*" >> "$TEST_DIR/changes" ;;
esac`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+stub+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, iface := range []string{"eth0", "wg0"} {
		c := config{Interface: iface, PrivateKey: testPub}
		suspendPeers(t.Context(), testLogger(), c)
		if err := ensureInterface(t.Context(), testLogger(), c, false); err == nil {
			t.Fatal("configured a foreign link")
		}
		if reconcile(t.Context(), testLogger(), c, false, true, func(error) {}) {
			t.Fatal("foreign interface reported ready")
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "changes")); !os.IsNotExist(err) {
		t.Fatal("attempted to modify an unrelated interface")
	}
}

func TestTunnelInterfaceMustNameOneLink(t *testing.T) {
	for _, name := range []string{"-h", "--help", ".", "..", "all", "interfaces", "wg0\n"} {
		if validIfname(name) {
			t.Errorf("accepted ambiguous interface name %q", name)
		}
	}
}

func TestTunnelKeyRotationRequiresPreviousPublicKey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("TEST_DIR", dir)
	t.Setenv("HPG_ALLOW_UNFILTERED_TUNNELS", "0")
	t.Setenv("NEW_KEY", testPub)
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte(otherPub), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, stub := range map[string]string{
		"ip": `[ "$*" = "-j -d link show" ] || exit 1
echo '[{"ifname":"wg-tun0","linkinfo":{"info_kind":"wireguard"}}]'`,
		"nft": `/bin/cat >/dev/null
echo nft >> "$TEST_DIR/changes"
if [ "$SWAP" = 1 ]; then echo '(none)' > "$TEST_DIR/key"; fi
exit "$NFT_RESULT"`,
		"wg": `case "$*" in
  "show wg-tun0 public-key") /bin/cat "$TEST_DIR/key" ;;
  pubkey) /bin/cat ;;
  "set wg-tun0 private-key "*)
    [ "$(/bin/cat "$4")" = "$NEW_KEY" ] || exit 1
    echo set >> "$TEST_DIR/changes"
    echo "$NEW_KEY" > "$TEST_DIR/key" ;;
  *) exit 1 ;;
esac`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+stub+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ctx, log := t.Context(), testLogger()
	c := config{Interface: "wg-tun0", PrivateKey: testPub, ListenPort: "51821", TunnelTransport: "udp"}
	t.Setenv("NFT_RESULT", "0")
	t.Setenv("SWAP", "0")
	if verifyTunnel(ctx, c, true) == nil {
		t.Fatal("ordinary restart accepted previous key")
	}
	for _, previous := range []string{"", "(none)", testPub} {
		if rotateTunnelKey(ctx, log, c, previous) == nil {
			t.Fatal("accepted missing, invalid or mismatched previous key")
		}
	}
	changes := filepath.Join(dir, "changes")
	if _, err := os.Stat(changes); !os.IsNotExist(err) {
		t.Fatal("changed host without verifying ownership")
	}
	t.Setenv("NFT_RESULT", "1")
	if rotateTunnelKey(ctx, log, c, otherPub) == nil {
		t.Fatal("rotation ignored isolation failure")
	}
	t.Setenv("NFT_RESULT", "0")
	t.Setenv("SWAP", "1")
	if rotateTunnelKey(ctx, log, c, otherPub) == nil {
		t.Fatal("rotation missed a link replacement during firewall setup")
	}
	t.Setenv("SWAP", "0")
	if err := os.WriteFile(key, []byte(otherPub), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rotateTunnelKey(ctx, log, c, otherPub); err != nil {
		t.Fatal(err)
	}
	if err := verifyTunnel(ctx, c, false); err != nil {
		t.Fatalf("restart after rotation: %v", err)
	}
	if got := wgCalls(t, changes); strings.Count(got, "set\n") != 1 {
		t.Fatalf("want exactly one key change, got %q", got)
	}
}

func TestTunnelCreationRetriesWithoutAdoptingKeylessLinks(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("TEST_DIR", dir)
	t.Setenv("NEW_KEY", testPub)
	for name, stub := range map[string]string{
		"ip": `cd "$TEST_DIR" || exit 1
case "$*" in
  "-j -d link show")
    if [ -f name ]; then
      printf '[{"ifname":"%s","linkinfo":{"info_kind":"wireguard"}}]\n' "$(/bin/cat name)"
    else echo '[]'; fi ;;
  "link show wg-tun0") [ -f name ] && [ "$(/bin/cat name)" = wg-tun0 ] ;;
  "link add name hpg"*" type wireguard")
    [ ! -f name ] || exit 1
    echo "$4" > name
    echo '(none)' > key ;;
  "link del dev hpg"*)
    [ "$4" = "$(/bin/cat name)" ] || exit 1
    /bin/rm name key ;;
  "link set dev hpg"*" name wg-tun0")
    [ "$4" = "$(/bin/cat name)" ] && [ "$(/bin/cat key)" = "$NEW_KEY" ] || exit 1
    echo wg-tun0 > name ;;
  "link set wg-tun0 up") [ "$(/bin/cat name)" = wg-tun0 ] && [ "$(/bin/cat key)" = "$NEW_KEY" ] ;;
  *) exit 1 ;;
esac`,
		"wg": `cd "$TEST_DIR" || exit 1
case "$1" in
  pubkey) /bin/cat ;;
  show) [ "$2" = "$(/bin/cat name)" ] && /bin/cat key ;;
  set)
    [ "$2" = "$(/bin/cat name)" ] && [ "$FAIL" = 0 ] || exit 1
    /bin/cat "$4" > key ;;
  *) exit 1 ;;
esac`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+stub+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ctx, log := t.Context(), testLogger()
	c := config{Interface: "wg-tun0", PrivateKey: testPub, ListenPort: "51821"}
	t.Setenv("FAIL", "1")
	if err := ensureInterface(ctx, log, c, false); err == nil || !strings.Contains(err.Error(), "wg set") {
		t.Fatalf("expected interrupted key installation, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "name")); !os.IsNotExist(err) {
		t.Fatal("left unfinished link after failed key installation")
	}
	t.Setenv("FAIL", "0")
	if err := verifyTunnel(ctx, c, true); err != nil {
		t.Fatal(err)
	}
	if err := ensureInterface(ctx, log, c, false); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	if err := verifyTunnel(ctx, c, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key"), []byte("(none)"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ensureInterface(ctx, log, c, false) == nil || verifyTunnel(ctx, c, true) == nil {
		t.Fatal("adopted an existing keyless link")
	}
}

func TestTunnelUpgradeAndHealth(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("HPG_REQUIRE_NFTABLES", "0")
	t.Setenv("HPG_ALLOW_UNFILTERED_TUNNELS", "0")
	stub := `#!/bin/sh
[ "$*" = "-c -f -" ] || exit 1
/bin/cat >/dev/null
exit "$NFT_RESULT"
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte("#!/bin/sh\necho '[]'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wg"), []byte("#!/bin/sh\n[ \"$1\" = pubkey ] && /bin/cat\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	c := config{Interface: "wg-tun0", TunnelTransport: "auto", PrivateKey: "invalid"}
	check := func(want bool) {
		t.Helper()
		if err := tunnelPreflight(t.Context(), testLogger(), c); (err == nil) != want {
			t.Fatalf("preflight error = %v, want success=%v", err, want)
		}
	}
	t.Setenv("NFT_RESULT", "0")
	check(false)
	c.PrivateKey = testPub
	check(true)
	t.Setenv("NFT_RESULT", "1")
	check(false)
	t.Setenv("HPG_ALLOW_UNFILTERED_TUNNELS", "1")
	check(true)
	c.TunnelTransport = "wss"
	check(false)
	c.TunnelTransport = "udp"
	t.Setenv("HPG_REQUIRE_NFTABLES", "1")
	check(false)

	path := filepath.Join(dir, "ready")
	for _, ready := range []bool{false, true, false, true} {
		setTunnelReady(testLogger(), path, ready)
		if _, err := os.Stat(path); (err == nil) != ready {
			t.Fatalf("marker error = %v, ready=%v", err, ready)
		}
	}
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
