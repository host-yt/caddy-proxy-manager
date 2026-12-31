// hpg-node-agent runs on each Caddy node as a privileged sidecar. Its
// sole job is to keep wg-tun0 (customer-tunnel WireGuard interface) in
// sync with the peer list the control panel exposes at
// /api/node/wg/peers, plus static nftables rules that drop every flow a
// peer opens (peers only answer node-initiated connections).
//
// Configuration is env-based:
//
//	HPG_PANEL_URL        e.g. https://proxy.example.com
//	HPG_NODE_TOKEN       per-node bearer token (matches caddy_nodes.agent_token_hash)
//	HPG_WG_INTERFACE     defaults to wg-tun0
//	HPG_WG_LISTEN_PORT   defaults to 51821
//	HPG_WG_PRIVATE_KEY   base64 server-side private key (matches caddy_nodes.tunnel_privkey)
//	HPG_WG_GATEWAY_IP    e.g. 100.96.1.1/16 (this node's tunnel gateway IP + subnet)
//	HPG_POLL_INTERVAL    defaults to 30s
//
// The agent assumes wireguard-tools and nftables are installed and that
// it runs as root (NET_ADMIN cap is enough; in Docker mount /dev/net/tun
// and add cap_add: NET_ADMIN). It is deliberately tiny: ~250 LoC, no
// third-party deps beyond Go's stdlib.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type config struct {
	PanelURL         string
	NodeToken        string
	Interface        string
	ListenPort       string
	PrivateKey       string
	GatewayCIDR      string
	PollInterval     time.Duration
	TunnelTransport  string // "udp"|"wss"|"auto"; default "udp"
	WstunnelPort     int    // loopback port for wstunnel server; default 0 (disabled)
	WstunnelBindAddr string // host IP wstunnel listens on; never 0.0.0.0
	AccessLogPath    string // Caddy access-log file to tail+forward; "" = disabled
	WAFAuditLogPath  string // Coraza audit-log to tail and forward; "" = disabled
	// StateDir (HPG_AGENT_STATE_DIR) is a writable directory where forwarders
	// persist their read offset (.hpgpos). The log volume is usually mounted
	// read-only, so the sidecar must live elsewhere or every restart replays the
	// whole log. Empty falls back to <log>.hpgpos next to the log (legacy).
	StateDir string
	// ForwardTailOnly (HPG_FORWARD_TAIL_ONLY=1): on first run with no saved
	// position, skip the existing log backlog (start at EOF) instead of forwarding
	// it once. Default false so an upgrade/first start never silently drops
	// accumulated access + WAF events.
	ForwardTailOnly bool
}

// agentHTTP is a client-level backstop timeout: requests already set a
// per-call context deadline, but http.DefaultClient has none, so a future
// caller that forgets the ctx deadline would hang forever.
var agentHTTP = &http.Client{Timeout: 30 * time.Second}

// forwardHealth is the node-level forwarding diagnostic captured each
// firewall reconcile and shipped with stats so the panel can show WHY a
// peer is provisioned-but-dead (the silent blackhole modes).
type forwardHealth struct {
	IPForwardEnabled          bool   `json:"ip_forward_enabled"`
	ForwardPolicyDropDetected bool   `json:"forward_policy_drop_detected"`
	DockerRulesInstalled      bool   `json:"docker_rules_installed"`
	FirewallBackend           string `json:"firewall_backend"` // nft|iptables-legacy|firewalld|ufw|none
	MTU                       int    `json:"mtu"`
	ListenPort                string `json:"listen_port"`
	LastSetupError            string `json:"last_setup_error,omitempty"`
	WstunnelHealthy           *bool  `json:"wstunnel_healthy,omitempty"` // nil on UDP nodes; gates WSS advertising
	// PSKSupported tells the panel this agent applies peers[].preshared_key.
	// Pointer + omitempty only for symmetry with the rest; this build always
	// sets it, and the panel treats a missing field as "old agent".
	PSKSupported *bool `json:"psk_supported,omitempty"`
	// GeoIPDBPresent: the panel emits the maxmind matcher per node only when
	// this node has the mmdb, else Caddy rejects the node's whole /load.
	GeoIPDBPresent *bool `json:"geoip_db_present,omitempty"`
}

// healthState holds the latest forwarding diagnostic + setup error string.
// Written on the (single-goroutine) reconcile path, read by the stats
// reporter; a plain mutex keeps it race-free without restructuring.
type healthState struct {
	mu sync.Mutex
	h  forwardHealth
}

func (s *healthState) set(h forwardHealth) {
	s.mu.Lock()
	s.h = h
	s.mu.Unlock()
}

func (s *healthState) get() forwardHealth {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.h
}

// health is the process-wide forwarding diagnostic shared between reconcile
// (writer) and reportStats (reader).
var health healthState

// wstunnelRunning is true while the wstunnel server is actually supervised. The
// panel reads this (via the node diag) to gate WSS route/installer rendering -
// it must never advertise WSS for a node that is not serving it.
var wstunnelRunning atomic.Bool

// wstunnelIngressOK is true when the host firewall actually lets Caddy's
// bridge->host hop reach the wstunnel port. WSS health = process up AND ingress
// reachable, so we never advertise WSS that Caddy can't reach (Oracle INPUT).
var wstunnelIngressOK atomic.Bool

func loadConfig() (config, error) {
	c := config{
		PanelURL:     os.Getenv("HPG_PANEL_URL"),
		NodeToken:    os.Getenv("HPG_NODE_TOKEN"),
		Interface:    envOr("HPG_WG_INTERFACE", "wg-tun0"),
		ListenPort:   envOr("HPG_WG_LISTEN_PORT", "51821"),
		PrivateKey:   os.Getenv("HPG_WG_PRIVATE_KEY"),
		GatewayCIDR:  os.Getenv("HPG_WG_GATEWAY_IP"),
		PollInterval: 30 * time.Second,
		// Empty disables forwarding. Set to the shared Caddy access-log file.
		AccessLogPath:   os.Getenv("HPG_CADDY_ACCESS_LOG"),
		WAFAuditLogPath: os.Getenv("HPG_CADDY_WAF_AUDIT_LOG"),
		StateDir:        os.Getenv("HPG_AGENT_STATE_DIR"),
		ForwardTailOnly: os.Getenv("HPG_FORWARD_TAIL_ONLY") == "1",
	}
	if d := os.Getenv("HPG_POLL_INTERVAL"); d != "" {
		v, err := time.ParseDuration(d)
		if err != nil || v <= 0 {
			return c, fmt.Errorf("invalid HPG_POLL_INTERVAL %q: expected a positive duration", d)
		}
		c.PollInterval = v
	}
	c.TunnelTransport = envOr("HPG_TUNNEL_TRANSPORT", "udp")
	switch c.TunnelTransport {
	case "udp", "wss", "auto":
	default:
		log.Fatalf("invalid HPG_TUNNEL_TRANSPORT %q: must be one of udp, wss, auto", c.TunnelTransport)
	}
	c.WstunnelPort = 0
	if p := os.Getenv("HPG_WSTUNNEL_PORT"); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
			c.WstunnelPort = n
		}
	}
	// Determine bind address for wstunnel: explicit env > WG gateway IP > 127.0.0.1.
	// Never bind to 0.0.0.0 - the nft allowlist is a second layer, not a first one.
	if v := os.Getenv("HPG_WSTUNNEL_BIND_ADDR"); v != "" {
		c.WstunnelBindAddr = v
	} else if c.GatewayCIDR != "" {
		// Extract the host part of the CIDR (e.g. "100.96.1.1/16" -> "100.96.1.1").
		if ip, _, err := net.ParseCIDR(c.GatewayCIDR); err == nil && ip.To4() != nil {
			c.WstunnelBindAddr = ip.String()
		}
	}
	if c.WstunnelBindAddr == "" {
		c.WstunnelBindAddr = "127.0.0.1"
	}
	if c.PanelURL == "" || c.NodeToken == "" || c.PrivateKey == "" || c.GatewayCIDR == "" {
		return c, fmt.Errorf("missing required env: HPG_PANEL_URL, HPG_NODE_TOKEN, HPG_WG_PRIVATE_KEY, HPG_WG_GATEWAY_IP")
	}
	// Interface + port are interpolated raw into the nft script; a malformed
	// value would break the ruleset (or inject rules). Linux ifname is <=15
	// chars, [A-Za-z0-9._-]; port is 1..65535.
	if !validIfname(c.Interface) {
		return c, fmt.Errorf("invalid HPG_WG_INTERFACE %q", c.Interface)
	}
	if n, err := strconv.Atoi(c.ListenPort); err != nil || n < 1 || n > 65535 {
		return c, fmt.Errorf("invalid HPG_WG_LISTEN_PORT %q", c.ListenPort)
	}
	return c, nil
}

// sanitizeCIDRList validates a comma-separated CIDR list before it is
// interpolated into the nft script. IPv4 only (the rule uses `ip saddr`), so an
// IPv6 CIDR is rejected as a config footgun. Returns def if anything is
// malformed, so a hostile env value can never inject nft rules.
func sanitizeCIDRList(in, def string) string {
	parts := strings.Split(in, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		ip, _, err := net.ParseCIDR(p)
		if err != nil || ip.To4() == nil {
			return def
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return def
	}
	return strings.Join(out, ", ")
}

// dockerBridgeCIDRs returns the IPv4 networks of docker bridge interfaces
// (docker0, br-*) so the wstunnel allowlist is exactly the Caddy-reachable
// bridges, not the whole 172.16/12. node-agent runs with host networking so it
// sees these interfaces. Empty when none are present.
func dockerBridgeCIDRs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, ifc := range ifaces {
		if ifc.Name != "docker0" && !strings.HasPrefix(ifc.Name, "br-") {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.To4() == nil {
				continue
			}
			network := &net.IPNet{IP: ipnet.IP.Mask(ipnet.Mask), Mask: ipnet.Mask}
			out = append(out, network.String())
		}
	}
	return out
}

// bridgeCIDRsByName returns the IPv4 CIDRs for a single named bridge interface.
// Returns nil when the interface is missing or has no IPv4 address.
func bridgeCIDRsByName(name string) []string {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.To4() == nil {
			continue
		}
		network := &net.IPNet{IP: ipnet.IP.Mask(ipnet.Mask), Mask: ipnet.Mask}
		out = append(out, network.String())
	}
	return out
}

// resolveWstunnelAllowCIDRs is the single source of truth for the wstunnel
// ingress allowlist. Precedence:
//  1. HPG_WSTUNNEL_ALLOW_CIDR - operator-supplied, validated
//  2. HPG_CADDY_BRIDGE - authoritative when set; fail-closed if unresolvable
//  3. auto-detect docker0/br-* only when HPG_CADDY_BRIDGE is unset
func resolveWstunnelAllowCIDRs(log *slog.Logger) []string {
	if env := os.Getenv("HPG_WSTUNNEL_ALLOW_CIDR"); env != "" {
		if s := sanitizeCIDRList(env, ""); s != "" {
			return strings.Split(s, ", ")
		}
	}
	if bridge := os.Getenv("HPG_CADDY_BRIDGE"); bridge != "" {
		// HPG_CADDY_BRIDGE is authoritative: never fall through to auto-detect.
		if _, _, err := net.ParseCIDR(bridge); err == nil {
			// Explicit CIDR value - validate and return; nil on rejection.
			if s := sanitizeCIDRList(bridge, ""); s != "" {
				return strings.Split(s, ", ")
			}
			log.Warn("HPG_CADDY_BRIDGE is set but CIDR was rejected (e.g. IPv6); WSS ingress closed", "value", bridge)
			return nil
		}
		// Treat as interface name; nil if not found or no usable addr.
		if cidrs := bridgeCIDRsByName(bridge); len(cidrs) > 0 {
			return cidrs
		}
		log.Warn("HPG_CADDY_BRIDGE interface not found or no IPv4 addr; WSS ingress closed", "iface", bridge)
		return nil
	}
	// HPG_CADDY_BRIDGE unset - auto-detect docker/bridge networks.
	if br := dockerBridgeCIDRs(); len(br) > 0 {
		return br
	}
	return nil
}

// validIfname excludes option-like names and wg show's special selectors.
func validIfname(s string) bool {
	if s == "" || len(s) > 15 || s[0] == '-' || s == "." || s == ".." || s == "all" || s == "interfaces" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// validPubkey checks a WireGuard base64 public key (32 bytes → 44 chars, '='
// terminated). validAllowedIP checks a CIDR. Both guard against a malformed
// panel response breaking the WHOLE syncconf (one bad peer = all peers lost).
func validPubkey(s string) bool {
	if len(s) != 44 || !strings.HasSuffix(s, "=") {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

func validAllowedIP(s string) bool {
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	// "node-agent doctor" (subcommand) and "node-agent -doctor" (flag) both
	// run the preflight checks and exit - never falls through to the agent loop.
	if len(os.Args) > 1 && os.Args[1] == "doctor" {
		os.Exit(runDoctor())
	}
	preflight := flag.Bool("tunnel-preflight", false, "check tunnel upgrade compatibility without changing the host")
	var rotateFrom string
	flag.Func("rotate-from-public-key", "replace the specified previous tunnel public key with the configured key and exit", func(value string) error {
		if !validPubkey(value) {
			return fmt.Errorf("expected the previous WireGuard public key")
		}
		rotateFrom = value
		return nil
	})
	dry := flag.Bool("dry-run", false, "print actions, do not execute")
	doctor := flag.Bool("doctor", false, "run preflight diagnostics and exit")
	flag.Parse()
	if *doctor {
		os.Exit(runDoctor())
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := loadConfig()
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(2)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if rotateFrom != "" {
		if *dry || *preflight {
			log.Error("rotation cannot be combined with dry-run or preflight")
			os.Exit(2)
		}
		if err := rotateTunnelKey(ctx, log, cfg, rotateFrom); err != nil {
			log.Error("tunnel rotation failed", "err", err)
			os.Exit(3)
		}
		return
	}

	if *preflight {
		if err := tunnelPreflight(ctx, log, cfg); err != nil {
			log.Error("tunnel upgrade blocked", "err", err)
			os.Exit(3)
		}
		return
	}

	// Optional: front this node's Caddy admin API so the panel authenticates
	// to the agent instead of reaching an unauthenticated port on the mesh.
	// Dormant unless configured; a broken configuration is fatal rather than
	// leaving the operator thinking the API is protected.
	if _, err := startAdminProxy(ctx, log, adminProxyConfig{
		Listen:   os.Getenv("HPG_ADMIN_PROXY_LISTEN"),
		Key:      os.Getenv("HPG_ADMIN_PROXY_KEY"),
		AdminURL: envOr("HPG_CADDY_ADMIN_URL", "http://127.0.0.1:2019"),
		// Optional: Caddy's admin endpoint as a filesystem socket. Preferred
		// over AdminURL whenever it is live, so the node can be moved off TCP
		// without a restart on either side.
		AdminSocket: strings.TrimSpace(os.Getenv("HPG_CADDY_ADMIN_SOCKET")),
	}); err != nil {
		log.Error("admin proxy config", "err", err)
		os.Exit(2)
	}

	if cfg.TunnelTransport != "udp" && os.Getenv("HPG_WSTUNNEL_BIND_ADDR") == "" {
		log.Warn("HPG_WSTUNNEL_BIND_ADDR is unset: wstunnel binds the tunnel gateway, which Caddy normally cannot reach. "+
			"Set it to Caddy's host.docker.internal address", "bind", cfg.WstunnelBindAddr)
	}

	// The wstunnel listener requires its own nft input allowlist.
	var wssCancel context.CancelFunc
	wssStart := func() {
		if wssCancel != nil {
			return // already running
		}
		if _, err := exec.LookPath("wstunnel"); err != nil {
			if cfg.TunnelTransport == "wss" {
				log.Error("transport=wss but wstunnel binary not found - cannot serve WSS, aborting", "err", err)
				os.Exit(4)
			}
			log.Warn("transport=auto but wstunnel binary not found - WSS fallback disabled, UDP only", "err", err)
			return
		}
		var wctx context.Context
		wctx, wssCancel = context.WithCancel(ctx)
		go superviseWstunnel(wctx, log, cfg)
	}
	wssStop := func(reason string, err error) {
		if wssCancel == nil {
			return
		}
		log.Warn("stopping wstunnel: "+reason, "err", err)
		wssCancel()
		wssCancel = nil
		wstunnelRunning.Store(false)
	}
	// wssReconcile (re)decides wstunnel state from the latest firewall result.
	wssReconcile := func(nftErr error) {
		if cfg.TunnelTransport == "udp" || cfg.WstunnelPort <= 0 {
			return
		}
		if nftErr != nil {
			if cfg.TunnelTransport == "wss" {
				log.Error("transport=wss but firewall isolation failed - refusing to expose wstunnel, aborting", "err", nftErr)
				os.Exit(5)
			}
			wssStop("firewall isolation failed (auto -> UDP only)", nftErr)
			return
		}
		wssStart()
	}
	const marker = "/run/hpg-tunnel-ready"
	if !*dry {
		setTunnelReady(log, marker, false)
	}
	poll := func(ready bool) bool {
		ok := reconcile(ctx, log, cfg, *dry, ready, wssReconcile)
		if !*dry {
			setTunnelReady(log, marker, ok)
		}
		return ok
	}
	ready := poll(false)

	log.Info("agent up", "iface", cfg.Interface, "panel", cfg.PanelURL, "poll", cfg.PollInterval.String(),
		"wstunnel_bind", cfg.WstunnelBindAddr)

	// State dir holds the forwarders' read-offset sidecars. Create it eagerly so
	// the first writeForwardPos succeeds (the log volume itself is usually :ro).
	if cfg.StateDir != "" && !*dry {
		if err := os.MkdirAll(cfg.StateDir, 0o755); err != nil {
			log.Warn("cannot create state dir; forward offsets won't persist", "dir", cfg.StateDir, "err", err)
		}
	}
	// Access-log forwarder: tail the shared Caddy access-log file and POST new
	// lines to the panel. Opt-in via HPG_CADDY_ACCESS_LOG; off by default.
	if cfg.AccessLogPath != "" && !*dry {
		go forwardAccessLogs(ctx, log, cfg)
	}
	// WAF audit-log forwarder: tail Coraza NDJSON audit log and POST events
	// to the panel. Opt-in via HPG_CADDY_WAF_AUDIT_LOG; off by default.
	if cfg.WAFAuditLogPath != "" && !*dry {
		go forwardWAFEvents(ctx, log, cfg)
	}

	t := time.NewTicker(cfg.PollInterval)
	defer t.Stop()
	// GeoIP check is throttled to ~30 min, not every 30s tick. Run once at
	// startup so a fresh node converges quickly.
	var lastGeoSync time.Time
	syncGeoIP(ctx, log, cfg)
	lastGeoSync = time.Now()
	for {
		select {
		case <-ctx.Done():
			log.Info("shutting down")
			return
		case <-t.C:
			ready = poll(ready)
			// Throttle the GeoIP DB check independently of the fast poll tick.
			if time.Since(lastGeoSync) >= geoSyncInterval {
				syncGeoIP(ctx, log, cfg)
				lastGeoSync = time.Now()
			}
		}
	}
}

func setTunnelReady(log *slog.Logger, path string, ready bool) {
	var err error
	if ready {
		err = os.WriteFile(path, nil, 0o600)
	} else if err = os.Remove(path); os.IsNotExist(err) {
		return
	}
	if err != nil {
		log.Error("cannot update tunnel health", "err", err)
	}
}

// Even installing drops for the wrong host interface can disconnect the node.
func verifyTunnel(ctx context.Context, c config, allowMissing bool) error {
	return checkTunnel(ctx, c, allowMissing, "")
}

// Only the one-shot rotation command can supply a previous key.
func checkTunnel(ctx context.Context, c config, allowMissing bool, previous string) error {
	if !validIfname(c.Interface) {
		return fmt.Errorf("invalid tunnel interface %q", c.Interface)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "ip", "-j", "-d", "link", "show").Output()
	if err != nil {
		return fmt.Errorf("cannot inspect host links: %w", err)
	}
	var links []struct {
		Name string `json:"ifname"`
		Info struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	if err := json.Unmarshal(raw, &links); err != nil {
		return err
	}
	found := false
	for _, link := range links {
		if link.Name == c.Interface {
			if link.Info.Kind != "wireguard" {
				return fmt.Errorf("%s is not a WireGuard interface", c.Interface)
			}
			found = true
			break
		}
	}
	cmd := exec.CommandContext(ctx, "wg", "pubkey")
	cmd.Stdin = strings.NewReader(c.PrivateKey + "\n")
	want, err := cmd.Output()
	key := strings.TrimSpace(string(want))
	if err != nil || !validPubkey(key) {
		return fmt.Errorf("cannot derive public key from HPG_WG_PRIVATE_KEY")
	}
	if !found {
		if allowMissing {
			return nil
		}
		return fmt.Errorf("missing WireGuard interface %s", c.Interface)
	}
	live, err := run(ctx, false, "wg", "show", c.Interface, "public-key")
	if err != nil {
		return fmt.Errorf("cannot verify WireGuard interface %s: %w", c.Interface, err)
	}
	live = strings.TrimSpace(live)
	if previous != "" {
		if !validPubkey(previous) || live != previous {
			return fmt.Errorf("WireGuard interface %s does not match the previous public key", c.Interface)
		}
		return nil
	}
	if key != live {
		return fmt.Errorf("WireGuard interface %s does not match HPG_WG_PRIVATE_KEY", c.Interface)
	}
	return nil
}

func rotateTunnelKey(ctx context.Context, log *slog.Logger, c config, previous string) error {
	if previous == "" {
		return fmt.Errorf("missing previous public key")
	}
	if err := checkTunnel(ctx, c, false, previous); err != nil {
		return err
	}
	if err := ensureFirewall(ctx, log, c, false); err != nil && (!allowExternalFirewall() || c.TunnelTransport == "wss") {
		return err
	}
	if err := checkTunnel(ctx, c, false, previous); err != nil {
		return err
	}
	if err := setTunnelKey(ctx, c); err != nil {
		return err
	}
	return verifyTunnel(ctx, c, false)
}

func allowExternalFirewall() bool {
	return os.Getenv("HPG_REQUIRE_NFTABLES") != "1" && os.Getenv("HPG_ALLOW_UNFILTERED_TUNNELS") == "1"
}

func tunnelPreflight(ctx context.Context, log *slog.Logger, c config) error {
	if err := verifyTunnel(ctx, c, true); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(isolationScript(log, c))
	if out, err := cmd.CombinedOutput(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !allowExternalFirewall() || c.TunnelTransport == "wss" {
			return fmt.Errorf("nft check failed (%w) %s. HPG_REQUIRE_NFTABLES=0 alone suspends unprotected peers. See docs/MULTI_NODE.md before upgrading", err, strings.TrimSpace(string(out)))
		}
		log.Warn("UDP only, verify operator-managed input and forward drops before upgrading")
	}
	return nil
}

// Check isolation before bringing up an existing interface or polling the panel.
// The same gate runs on startup and after every host firewall reload.
func reconcile(ctx context.Context, log *slog.Logger, c config, dry, ready bool, wssReconcile func(error)) bool {
	if ctx.Err() != nil {
		return ready
	}
	hh := forwardHealth{ListenPort: c.ListenPort}
	if !dry {
		if err := verifyTunnel(ctx, c, !ready); err != nil {
			if ctx.Err() != nil {
				return ready
			}
			log.Error("refusing to manage interface", "err", err)
			hh.LastSetupError = err.Error()
			health.set(hh)
			wssReconcile(err)
			return false
		}
	}
	nftErr := ensureFirewall(ctx, log, c, dry)
	if ctx.Err() != nil {
		return ready
	}
	if nftErr != nil {
		hh.LastSetupError = nftErr.Error()
		strict := os.Getenv("HPG_REQUIRE_NFTABLES") == "1"
		suspended := false
		installed := tunnelDropsInstalled(ctx, c.Interface)
		if ctx.Err() != nil {
			return ready
		}
		switch {
		case installed:
			log.Warn("nft update failed, existing tunnel isolation verified", "err", nftErr)
		case allowExternalFirewall():
			log.Warn("tunnel isolation unverified, relying on operator firewall", "err", nftErr)
		default:
			log.Error("tunnel isolation unverified, suspending peers. Run -tunnel-preflight and see docs/MULTI_NODE.md", "err", nftErr)
			suspendPeers(ctx, log, c)
			suspended = true
		}
		if ctx.Err() != nil {
			return ready
		}
		wssReconcile(nftErr)
		if strict && !ready {
			log.Error("HPG_REQUIRE_NFTABLES=1 set, aborting")
			os.Exit(3)
		}
		if suspended {
			health.set(hh)
			go reportStats(ctx, log, c)
			return false
		}
	}
	if !ready {
		if err := ensureInterface(ctx, log, c, dry); err != nil {
			if ctx.Err() != nil {
				return false
			}
			log.Error("interface setup failed", "err", err)
			os.Exit(1)
		}
	}
	hh.IPForwardEnabled = ensureIPForward(ctx, log, dry)
	hh.FirewallBackend = detectFirewallBackend(ctx)
	// Docker can flush DOCKER-USER on restart.
	hh.DockerRulesInstalled = ensureDockerUserRules(ctx, log, c.Interface, dry)
	if nftErr == nil {
		ensureWstunnelHostInputRule(ctx, log, c, dry)
		if ctx.Err() != nil {
			return ready
		}
		wssReconcile(nil)
	}
	hh.ForwardPolicyDropDetected = forwardPolicyDropDetected(ctx, log)
	hh.MTU = currentTunnelMTU(c.Interface)
	health.set(hh)
	return syncPeers(ctx, log, c, dry, ready)
}

// ensureIPForward makes sure net.ipv4.ip_forward=1; without it the kernel
// will not route tunnel->backend at all (silent blackhole). Best-effort:
// read /proc, and if 0 try `sysctl -w`. Returns the effective state.
func ensureIPForward(ctx context.Context, log *slog.Logger, dry bool) bool {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return false // /proc absent (non-Linux/dry container); unknown -> false
	}
	if strings.TrimSpace(string(b)) == "1" {
		return true
	}
	if dry {
		log.Info("(dry) would enable net.ipv4.ip_forward")
		return false
	}
	log.Warn("net.ipv4.ip_forward=0 - tunnel->backend forwarding is disabled; enabling")
	if _, err := run(ctx, false, "sysctl", "-w", "net.ipv4.ip_forward=1"); err != nil {
		log.Warn("sysctl ip_forward enable failed", "err", err)
		// Fall back to writing /proc directly (sysctl may be absent).
		_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644)
	}
	nb, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	return strings.TrimSpace(string(nb)) == "1"
}

// detectFirewallBackend reports which firewall stack the host runs so the
// panel can flag risky setups. Report-only: we never reconfigure firewalld
// or ufw zones (too easy to lock the operator out). Order matters - a host
// may have multiple installed; we report the one most likely to govern
// forwarding.
func detectFirewallBackend(ctx context.Context) string {
	// firewalld/ufw sit ON TOP of nft/iptables and own the FORWARD policy,
	// so detect them first via a quick active-state probe.
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if exec.CommandContext(c, "firewall-cmd", "--state").Run() == nil {
			return "firewalld"
		}
	}
	if _, err := exec.LookPath("ufw"); err == nil {
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		out, _ := exec.CommandContext(c, "ufw", "status").CombinedOutput()
		cancel()
		if strings.Contains(strings.ToLower(string(out)), "status: active") {
			return "ufw"
		}
	}
	if _, err := exec.LookPath("nft"); err == nil {
		return "nft"
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		return "iptables-legacy"
	}
	return "none"
}

// currentTunnelMTU reads the live MTU of iface (post-setup) for telemetry.
func currentTunnelMTU(iface string) int {
	b, err := os.ReadFile("/sys/class/net/" + iface + "/mtu")
	if err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			return n
		}
	}
	return 0
}

// ensureInterface brings wg-tun0 up (idempotent). Creates the iface,
// loads the private key, binds the listen port, and assigns the
// gateway IP/CIDR.
func ensureInterface(ctx context.Context, log *slog.Logger, c config, dry bool) error {
	// `ip link show wg-tun0` returns non-zero when the iface is absent;
	// only then do we create it. After create the rest is idempotent.
	if _, err := run(ctx, dry, "ip", "link", "show", c.Interface); err != nil {
		log.Info("creating interface", "iface", c.Interface)
		if err := createTunnel(ctx, log, c); err != nil {
			return err
		}
	} else if !dry {
		// A link may have appeared while nft applied the rules.
		if err := verifyTunnel(ctx, c, false); err != nil {
			return err
		}
		if err := setTunnelKey(ctx, c); err != nil {
			return err
		}
	} else {
		log.Info("(dry) would set private key + listen port", "port", c.ListenPort)
	}
	// Address (idempotent: ip addr add is fine, dup returns error we ignore).
	_, _ = run(ctx, dry, "ip", "address", "add", c.GatewayCIDR, "dev", c.Interface)
	// MTU: probe the underlay path MTU to a public anchor and derive the WG
	// MTU (underlay - 80B WireGuard overhead). Falls back to 1420 (1500-80)
	// whenever the probe can't run, so a missing `ping` or filtered ICMP keeps
	// today's safe behaviour. 1420 still avoids the PMTU blackhole over WG/IPv4.
	mtu := deriveTunnelMTU(ctx, log, dry)
	_, _ = run(ctx, dry, "ip", "link", "set", c.Interface, "mtu", strconv.Itoa(mtu))
	// Bring up.
	if _, err := run(ctx, dry, "ip", "link", "set", c.Interface, "up"); err != nil {
		return fmt.Errorf("ip link set up: %w", err)
	}
	return nil
}

// Never publish a keyless link under the configured host name. A successful
// exclusive add gives this attempt ownership of a fresh, down staging link.
// Even a hard stop before rename leaves the target free for the next start.
func createTunnel(ctx context.Context, log *slog.Logger, c config) error {
	target := c.Interface
	c.Interface = "hpg" + rand.Text()[:12]
	if _, err := run(ctx, false, "ip", "link", "add", "name", c.Interface, "type", "wireguard"); err != nil {
		return fmt.Errorf("ip link add: %w", err)
	}
	published := false
	defer func() {
		if published {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := run(cleanup, false, "ip", "link", "del", "dev", c.Interface); err != nil {
			log.Warn("cannot remove unfinished tunnel", "iface", c.Interface, "err", err)
		}
	}()
	if err := setTunnelKey(ctx, c); err != nil {
		return err
	}
	if err := verifyTunnel(ctx, c, false); err != nil {
		return err
	}
	// Rename fails if another link claimed the target during setup.
	if _, err := run(ctx, false, "ip", "link", "set", "dev", c.Interface, "name", target); err != nil {
		return fmt.Errorf("publish WireGuard interface: %w", err)
	}
	published = true
	return nil
}

func setTunnelKey(ctx context.Context, c config) error {
	keyFile, err := writeTemp(c.PrivateKey)
	if err != nil {
		return err
	}
	defer os.Remove(keyFile)
	if _, err := run(ctx, false, "wg", "set", c.Interface, "private-key", keyFile, "listen-port", c.ListenPort); err != nil {
		return fmt.Errorf("wg set key/port: %w", err)
	}
	return nil
}

const (
	wgOverhead = 80   // WireGuard encapsulation overhead (IPv4/UDP)
	mtuDefault = 1420 // 1500 underlay - wgOverhead; safe fallback
	mtuFloor   = 1280 // IPv6 minimum; never go below this
)

// deriveTunnelMTU probes the underlay path MTU to a public anchor and returns
// pathMTU - wgOverhead, clamped to [mtuFloor, 1420]. Any failure (no ping,
// filtered ICMP, dry-run) returns mtuDefault, preserving today's behaviour.
func deriveTunnelMTU(ctx context.Context, log *slog.Logger, dry bool) int {
	if dry {
		return mtuDefault
	}
	pmtu := probePathMTU(ctx, "1.1.1.1")
	if pmtu <= 0 {
		log.Info("mtu probe unavailable, using default", "mtu", mtuDefault)
		return mtuDefault
	}
	mtu := pmtu - wgOverhead
	if mtu > mtuDefault {
		mtu = mtuDefault // never exceed the conservative default
	}
	if mtu < mtuFloor {
		mtu = mtuFloor
	}
	log.Info("derived tunnel mtu from path probe", "path_mtu", pmtu, "wg_mtu", mtu)
	return mtu
}

// probePathMTU binary-searches the largest DF-bit ICMP packet that reaches host,
// returning the underlay path MTU in bytes, or 0 if ping is unavailable / all
// probes fail. ping -M do sets the don't-fragment bit (Linux only; node-agent
// runs in a Linux container). -s is the ICMP payload, so total = payload + 28.
func probePathMTU(ctx context.Context, host string) int {
	const icmpHdr = 28
	if _, err := exec.LookPath("ping"); err != nil {
		return 0
	}
	lo, hi, best := mtuFloor, 1500, 0
	for lo <= hi {
		mid := (lo + hi) / 2
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := exec.CommandContext(pctx, "ping", "-M", "do", "-c", "1", "-W", "1",
			"-s", strconv.Itoa(mid-icmpHdr), host).Run()
		cancel()
		if err == nil {
			best = mid
			lo = mid + 1 // packet fit; try larger
		} else {
			hi = mid - 1 // too big (or dropped); try smaller
		}
	}
	return best
}

// Commit isolation first. Kernels lacking meter or MSS support must still
// enforce both ingress drops and the WSS listener allowlist.
func ensureFirewall(ctx context.Context, log *slog.Logger, c config, dry bool) error {
	const tableName = "hpg_tunnel"
	script := isolationScript(log, c)
	optional := tunnelOptionalNftScript(tableName, c.Interface, c.ListenPort)
	if dry {
		log.Info("(dry) nftables scripts", "isolation", script, "optional", optional)
		return nil
	}
	if err := applyNft(ctx, script); err != nil {
		return err
	}
	log.Info("nftables drop rule installed", "table", tableName, "iface", c.Interface)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := applyNft(ctx, optional); err != nil {
		log.Warn("handshake rate limit and MSS clamp unavailable", "err", err)
	}
	return nil
}

func isolationScript(log *slog.Logger, c config) string {
	const tableName = "hpg_tunnel"
	script := tunnelNftScript(tableName, c.Interface)
	// Only Caddy's bridge and loopback need the raw WebSocket listener.
	// Residual (a): kernel WireGuard always binds to 0.0.0.0 (`wg set listen-port`
	// has no per-address bind). Per-source restriction is done via nft/iptables
	// rules below; a precise listener bind is not feasible without replacing kernel WG.
	if c.TunnelTransport != "udp" && c.WstunnelPort > 0 {
		// resolveWstunnelAllowCIDRs is the single allow-list source; always sanitized.
		// Fail-closed to loopback-only when no CIDR resolves - raw ws:// stays unexposed.
		allowSet := "127.0.0.0/8"
		if cidrs := resolveWstunnelAllowCIDRs(log); len(cidrs) > 0 {
			allowSet = "127.0.0.0/8, " + strings.Join(cidrs, ", ")
		} else {
			log.Warn("wstunnel ingress restricted to loopback only - Caddy cannot reach wstunnel; " +
				"set HPG_CADDY_BRIDGE=<ifname|CIDR> or HPG_WSTUNNEL_ALLOW_CIDR=<CIDR> to Caddy's bridge subnet")
		}
		script += fmt.Sprintf(
			"add rule inet %s input tcp dport %d ip saddr != { %s } drop comment \"wstunnel: allowlist only\"\n",
			tableName, c.WstunnelPort, allowSet)
		log.Info("wstunnel ingress restricted", "allow", allowSet)
	}
	return script
}

func applyNft(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft -f: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

// A failed atomic update can leave the previous rules intact. Check both
// base chains in one snapshot, including the rules before each drop.
func tunnelDropsInstalled(ctx context.Context, iface string) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", "hpg_tunnel").Output()
	if err != nil {
		return false
	}
	ingress := fmt.Sprintf("iifname %q ", iface)
	var chain string
	var hooked, input, forward bool
	for _, line := range strings.Split(string(out), "\n") {
		line, _, _ = strings.Cut(strings.TrimSpace(line), " comment ")
		if strings.HasPrefix(line, "flags ") && strings.Contains(line, "dormant") {
			return false
		}
		switch line {
		case "chain input {", "chain forward {":
			chain = strings.Fields(line)[1]
			hooked = false
		case "}":
			chain = ""
		case ingress + "drop":
			if hooked && chain == "input" {
				input = true
			}
			if hooked && chain == "forward" {
				forward = true
			}
			chain = ""
		case "", "ct state established,related accept", ingress + "ct state established,related accept":
			continue
		case ingress + "icmp type echo-request accept":
			if chain != "input" {
				return false
			}
		default:
			if chain == "" {
				continue
			}
			if strings.HasPrefix(line, "type filter hook "+chain+" priority ") {
				hooked = true
				continue
			}
			// nft 1.1.7 prints the meter as an update to a dynamic set.
			if chain == "input" && strings.HasSuffix(line, " } drop") &&
				(strings.Contains(line, " meter hpg_tun_new { ") || strings.Contains(line, " add @hpg_tun_new { ")) {
				continue
			}
			return false
		}
	}
	return input && forward
}

// Keep peer keys and counters across a firewall outage. Returning false
// from reconcile makes the next successful poll run ensureInterface again.
func suspendPeers(ctx context.Context, log *slog.Logger, c config) {
	if err := verifyTunnel(ctx, c, false); err != nil {
		log.Error("refusing to suspend interface", "err", err)
		return
	}
	downCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	_, downErr := run(downCtx, false, "ip", "link", "set", "dev", c.Interface, "down")
	cancel()
	if downErr == nil || ctx.Err() != nil {
		return
	}
	if err := verifyTunnel(ctx, c, false); err != nil {
		log.Error("refusing to clear peers", "err", err)
		return
	}
	log.Error("cannot take tunnel down, clearing peers", "err", downErr)
	conf, _ := buildSyncconf(log, c, peerListReply{})
	path, err := writeTemp(conf)
	if err == nil {
		defer os.Remove(path)
		clearCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err = run(clearCtx, false, "wg", "syncconf", c.Interface, path)
		cancel()
	}
	if err != nil {
		log.Error("cannot clear peers", "err", err)
	}
}

// tunnelNftScript builds the base hpg_tunnel table. Every legit flow over the
// customer tunnel is opened by the node (Caddy -> peer), so peers may only
// answer: a peer-opened flow would reach the node's LAN, containers or the
// internet, and the peer-to-peer hop is the cross-tenant case of the same rule.
func tunnelNftScript(table, iface string) string {
	// add/delete/add replaces the table atomically: the first add makes the
	// delete valid on first install, and deleting the whole table (not
	// `flush table`, which left the named meter behind and made the re-add
	// clash) drops the old meter too. If any line fails, nft aborts the batch
	// and the kernel keeps the previous policy.
	return fmt.Sprintf(`
add table inet %[1]s
delete table inet %[1]s
add table inet %[1]s
add chain inet %[1]s forward { type filter hook forward priority -10; policy accept; }
add rule inet %[1]s forward ct state established,related accept comment "hpg: return traffic fast-path"
add rule inet %[1]s forward iifname "%[2]s" drop comment "tunnel peers never open forwarded flows"
add chain inet %[1]s input { type filter hook input priority 0; policy accept; }
add rule inet %[1]s input iifname "%[2]s" ct state established,related accept comment "hpg: tunnel return traffic"
add rule inet %[1]s input iifname "%[2]s" icmp type echo-request accept comment "hpg: tunnel ping"
add rule inet %[1]s input iifname "%[2]s" drop comment "tunnel peers never open node connections"
`, table, iface)
}

// Limit direct handshake attempts per source. Established data and the
// shared loopback hop from wstunnel must never share a packet cap.
func tunnelOptionalNftScript(table, iface, listenPort string) string {
	return fmt.Sprintf(`
insert rule inet %[1]s input iifname != "lo" udp dport %[3]s ct state new meter hpg_tun_new { ip saddr limit rate over 10/second burst 30 packets } drop comment "wg handshake rate limit"
add chain inet %[1]s mangle_fwd { type filter hook forward priority -150; policy accept; }
add rule inet %[1]s mangle_fwd oifname "%[2]s" tcp flags syn tcp option maxseg size set rt mtu comment "MSS clamp out"
add rule inet %[1]s mangle_fwd iifname "%[2]s" tcp flags syn tcp option maxseg size set rt mtu comment "MSS clamp in"
`, table, iface, listenPort)
}

// forwardPolicyDropDetected inspects the live ruleset for a forward base chain
// whose policy is drop. Such a chain (from an operator/host firewall) drops
// forwarded tunnel traffic regardless of our accept rules, because in nftables
// a drop in any base chain at a hook is terminal; on legacy iptables a FORWARD
// `policy DROP` does the same. We can't safely fix it from here (operator zones)
// so we surface it loudly AND report it. Best-effort: any probe error is
// ignored. Returns true if a drop policy was found in either backend.
func forwardPolicyDropDetected(ctx context.Context, log *slog.Logger) bool {
	detected := false
	// nftables path.
	if out, err := exec.CommandContext(ctx, "nft", "list", "ruleset").CombinedOutput(); err == nil {
		inForward := false
		for _, line := range strings.Split(string(out), "\n") {
			l := strings.TrimSpace(line)
			if strings.Contains(l, "hook forward") {
				inForward = true
				if strings.Contains(l, "policy drop") { // header may carry policy inline
					detected = true
					inForward = false
				}
				continue
			}
			if inForward {
				if strings.HasPrefix(l, "policy drop") {
					detected = true
				}
				if l == "}" {
					inForward = false
				}
			}
		}
	}
	// Legacy iptables path: `iptables -L FORWARD` header shows the policy.
	if out, err := exec.CommandContext(ctx, "iptables", "-L", "FORWARD", "-n").CombinedOutput(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "Chain FORWARD") && strings.Contains(l, "policy DROP") {
				detected = true
				break
			}
		}
	}
	if detected {
		log.Warn("host firewall has a 'forward' chain/policy DROP - it will drop tunnel->backend traffic; our DOCKER-USER accept covers Docker, but a host firewalld/ufw/base ruleset may still need accept for wg-tun0 forwarding")
	}
	return detected
}

// ensureDockerUserRules adds iptables ACCEPT rules in DOCKER-USER for iface.
// Docker sets FORWARD policy drop and routes all traffic through DOCKER-USER;
// without explicit accept here, tunnel->backend forwarding is silently dropped
// on hosts where Docker and the node-agent share the same network namespace.
// Re-run every poll: a Docker restart/daemon reload flushes DOCKER-USER.
// Returns true when DOCKER-USER is present AND both directions are accepted
// (so telemetry can distinguish "no Docker" from "Docker but insert failed").
func ensureDockerUserRules(ctx context.Context, log *slog.Logger, iface string, dry bool) bool {
	// Missing DOCKER-USER chain = Docker absent. Normal on bare-metal/VM
	// hosts; skip silently (not an error).
	if exec.CommandContext(ctx, "iptables", "-L", "DOCKER-USER", "-n").Run() != nil {
		return false
	}
	// Older agents accepted every packet from the tunnel; drop that rule so a
	// peer cannot open flows into the node network on legacy-iptables hosts.
	legacyIn := []string{"DOCKER-USER", "-i", iface, "-j", "ACCEPT"}
	for i := 0; i < 8 && !dry && exec.CommandContext(ctx, "iptables", append([]string{"-D"}, legacyIn...)...).Run() == nil; i++ {
		log.Info("iptables DOCKER-USER unrestricted tunnel accept removed", "iface", iface)
	}
	ok := true
	for _, ruleArgs := range dockerUserTunnelRules(iface) {
		dir := ruleArgs[1]
		if exec.CommandContext(ctx, "iptables", append([]string{"-C"}, ruleArgs...)...).Run() == nil {
			continue // already present
		}
		if dry {
			log.Info("(dry) would insert iptables DOCKER-USER rule", "dir", dir, "iface", iface)
			continue
		}
		// Docker present but insert failed = permission/backend error, not the
		// benign "no Docker" case. Surface it loudly so the operator gets a signal.
		if out, err := exec.CommandContext(ctx, "iptables", append([]string{"-I"}, ruleArgs...)...).CombinedOutput(); err != nil {
			ok = false
			log.Warn("iptables DOCKER-USER insert failed", "dir", dir, "iface", iface, "err", err, "out", strings.TrimSpace(string(out)))
		} else {
			log.Info("iptables DOCKER-USER accept added", "dir", dir, "iface", iface)
		}
	}
	return ok
}

// dockerUserTunnelRules lets the node open flows into the tunnel and admits
// only replies coming back out of it (peers never initiate, see tunnelNftScript).
func dockerUserTunnelRules(iface string) [][]string {
	return [][]string{
		{"DOCKER-USER", "-i", iface, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
		{"DOCKER-USER", "-o", iface, "-j", "ACCEPT"},
	}
}

// ensureWstunnelHostInputRule lets Caddy's bridge->host hop reach the wstunnel
// server on hosts with a default-REJECT INPUT (Oracle Cloud:
// `-A INPUT -j REJECT --reject-with icmp-host-prohibited`). Inserted at the top
// so it precedes that REJECT; idempotent, re-run every poll (reloads flush it).
// Stores the outcome in wstunnelIngressOK so WSS health reflects reachability:
// if the punch fails, Caddy can't reach wstunnel and we must NOT advertise WSS.
func ensureWstunnelHostInputRule(ctx context.Context, log *slog.Logger, c config, dry bool) {
	if c.TunnelTransport == "udp" || c.WstunnelPort <= 0 {
		wstunnelIngressOK.Store(true) // n/a on UDP nodes
		return
	}
	// resolveWstunnelAllowCIDRs shares logic with the nft setup site to avoid
	// drift; nil means no usable CIDR - fail closed and mark WSS unhealthy.
	cidrs := resolveWstunnelAllowCIDRs(log)
	if len(cidrs) == 0 {
		log.Warn("wstunnel ingress closed - no usable bridge CIDR; WSS is unreachable. "+
			"Set HPG_CADDY_BRIDGE=<ifname|CIDR> or HPG_WSTUNNEL_ALLOW_CIDR=<CIDR> to allow Caddy's bridge",
			"transport", c.TunnelTransport)
		wstunnelIngressOK.Store(false)
		return
	}
	// iptables-legacy absent (pure-nft host) = nothing to punch; our nft input
	// chain already accepts the resolved CIDRs, so ingress is fine.
	if exec.CommandContext(ctx, "iptables", "-L", "INPUT", "-n").Run() != nil {
		wstunnelIngressOK.Store(true)
		return
	}
	port := strconv.Itoa(c.WstunnelPort)
	ok := true
	for _, cidr := range cidrs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		body := []string{"-s", cidr, "-p", "tcp", "--dport", port, "-j", "ACCEPT"}
		if exec.CommandContext(ctx, "iptables", append([]string{"-C", "INPUT"}, body...)...).Run() == nil {
			continue // already present
		}
		if dry {
			log.Info("(dry) would insert iptables INPUT accept for wstunnel", "cidr", cidr, "port", port)
			continue
		}
		if out, err := exec.CommandContext(ctx, "iptables", append([]string{"-I", "INPUT", "1"}, body...)...).CombinedOutput(); err != nil {
			ok = false
			log.Warn("iptables INPUT wstunnel accept failed", "cidr", cidr, "port", port, "err", err, "out", strings.TrimSpace(string(out)))
		} else {
			log.Info("iptables INPUT wstunnel accept added", "cidr", cidr, "port", port)
		}
	}
	wstunnelIngressOK.Store(ok)
}

type peerEntry struct {
	Pubkey    string `json:"pubkey"`
	AllowedIP string `json:"allowed_ip"`
	Status    string `json:"status"`
	// PresharedKey is optional: absent for classic peers and for panels
	// that predate PSK support.
	PresharedKey string `json:"preshared_key"`
}

type peerListReply struct {
	Peers []peerEntry `json:"peers"`
	// PSKManaged says the panel knows this agent applies preshared keys and
	// is therefore stating the full key set. Absent (older panel, or one that
	// could not record the capability) means an omitted preshared_key carries
	// no intent at all, so nothing may be cleared from it.
	PSKManaged bool `json:"psk_managed"`
}

// syncPeers fetches the desired peer set from the panel and applies it
// to wg-tun0 via `wg syncconf`. Revoked peers are removed. Handshake
// timestamps are reported back as a best-effort observability signal.
// Refresh errors preserve prior readiness only while we still own the link.
func syncPeers(ctx context.Context, log *slog.Logger, c config, dry, ready bool) bool {
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	url := c.PanelURL + "/api/node/wg/peers"
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, url, nil)
	if err != nil {
		log.Warn("peer request", "err", err)
		return ready
	}
	req.Header.Set("Authorization", "Bearer "+c.NodeToken)
	// Declare PSK support on the request that consumes the peer list, not
	// only in the stats report: the panel must know what it is talking to
	// before it decides what to hand over. An agent predating PSKs sends no
	// such header, and the panel then refuses rather than feeding it a peer
	// set it would apply without the keys.
	req.Header.Set("X-HPG-Agent-PSK", "1")
	resp, err := agentHTTP.Do(req)
	if err != nil {
		log.Warn("pull failed", "err", err)
		return ready
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		log.Warn("pull non-200", "code", resp.StatusCode, "body", strings.TrimSpace(string(body)))
		return ready
	}
	var reply peerListReply
	if err := json.NewDecoder(resp.Body).Decode(&reply); err != nil {
		log.Warn("pull decode", "err", err)
		return ready
	}

	b, active := buildSyncconf(log, c, reply)
	if dry {
		log.Info("(dry) syncconf would apply", "peers", active)
		return true
	}
	confPath, err := writeTemp(b)
	if err != nil {
		log.Warn("temp conf", "err", err)
		return ready
	}
	defer os.Remove(confPath)
	// The named interface may have been replaced during the panel request.
	if err := verifyTunnel(pctx, c, false); err != nil {
		if ctx.Err() != nil {
			return ready
		}
		log.Error("refusing to sync peers", "err", err)
		return false
	}
	if _, err := run(pctx, false, "wg", "syncconf", c.Interface, confPath); err != nil {
		log.Warn("wg syncconf", "err", err)
		return ready
	}
	clearDroppedPSKs(pctx, log, c, reply)
	log.Info("reconciled", "peers", active)

	// Best-effort handshake report (form-encoded so the panel handler
	// stays trivial).
	go reportStats(ctx, log, c)
	return true
}

// buildSyncconf renders the `wg syncconf` body for the desired peer set and
// returns it with the count of peers that made the cut. syncconf replaces the
// whole peer set atomically - exactly the semantics we want (revoked peers
// disappear without an explicit `peer remove`).
func buildSyncconf(log *slog.Logger, c config, reply peerListReply) (string, int) {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nListenPort = %s\nPrivateKey = %s\n\n", c.ListenPort, c.PrivateKey)
	active := 0
	for _, p := range reply.Peers {
		if p.Status != "active" && p.Status != "pending" {
			continue
		}
		if p.Pubkey == "" || p.AllowedIP == "" {
			continue
		}
		// Reject malformed entries: one bad line would make `wg syncconf`
		// reject the entire config, dropping every peer at once.
		if !validPubkey(p.Pubkey) || !validAllowedIP(p.AllowedIP) {
			log.Warn("skipping malformed peer", "pubkey", p.Pubkey, "allowed_ip", p.AllowedIP)
			continue
		}
		// A PSK has the same wire shape as a pubkey (32 bytes, base64).
		// Drop the WHOLE peer on a bad one - emitting it without the PSK
		// would just fail the handshake silently.
		psk := ""
		if p.PresharedKey != "" {
			if !validPubkey(p.PresharedKey) {
				log.Warn("skipping peer with malformed preshared key", "pubkey", p.Pubkey)
				continue
			}
			psk = "PresharedKey = " + p.PresharedKey + "\n"
		}
		// PersistentKeepalive keeps the NAT mapping warm in both directions so
		// idle reverse-proxy tunnels don't blackhole (node→customer) until the
		// customer re-punches. 25s is the WireGuard-recommended value.
		fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\n%sAllowedIPs = %s\nPersistentKeepalive = 25\n\n", p.Pubkey, psk, p.AllowedIP)
		active++
	}
	return b.String(), active
}

// clearDroppedPSKs removes the preshared keys `wg syncconf` cannot. An absent
// PresharedKey line means "keep the current key", not "clear it", so a peer
// whose PSK the panel dropped (a key rotation onto a node whose agent no
// longer reports PSK support) would keep the stale key on the interface and
// fail every handshake, with the config claiming otherwise.
//
// Only a panel that says psk_managed is stating the full key set. Omission
// has other causes - an older panel, or one that could not record this
// agent's capability and so served the peers keyless - and inferring removal
// from those wipes every live key on the node at once.
func clearDroppedPSKs(ctx context.Context, log *slog.Logger, c config, reply peerListReply) {
	if !reply.PSKManaged {
		return
	}
	want := make(map[string]bool, len(reply.Peers))
	for _, p := range reply.Peers {
		if p.PresharedKey != "" {
			want[p.Pubkey] = true
		}
	}
	out, err := run(ctx, false, "wg", "show", c.Interface, "dump")
	if err != nil {
		return
	}
	for i, line := range strings.Split(strings.TrimSpace(out), "\n") {
		// First line is the interface itself; peers follow with
		// 0 pubkey, 1 psk ("(none)" when unset), 2 endpoint, ...
		fields := strings.Fields(line)
		if i == 0 || len(fields) < 7 || fields[1] == "(none)" || want[fields[0]] {
			continue
		}
		if _, err := run(ctx, false, "wg", "set", c.Interface, "peer", fields[0], "preshared-key", "/dev/null"); err != nil {
			log.Warn("could not clear a dropped preshared key - peer stays broken until the interface restarts",
				"pubkey", fields[0], "err", err)
			continue
		}
		log.Info("cleared the preshared key the panel dropped for this peer", "pubkey", fields[0])
	}
}

// peerStat is one peer's WireGuard counters as parsed from `wg show <iface> dump`.
type peerStat struct {
	Pubkey        string `json:"pubkey"`
	LastHandshake int64  `json:"last_handshake"` // unix epoch (0 = never)
	RxBytes       int64  `json:"rx_bytes"`
	TxBytes       int64  `json:"tx_bytes"`
	Endpoint      string `json:"endpoint"` // "(none)" mapped to ""
}

// forwardAccessLogs uses the same rotation-aware tail as WAF, but the panel
// deduplicates access logs by exact request body. Freeze each batch before
// posting so appends, rotation and restarts cannot change a retry.
func forwardAccessLogs(ctx context.Context, log *slog.Logger, c config) {
	endpoint := strings.TrimRight(c.PanelURL, "/") + "/internal/access-log"
	posPath := forwardPosPath(c.StateDir, c.AccessLogPath)
	tail := logTail{path: c.AccessLogPath, posPath: posPath, log: log}
	defer tail.close()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	// A pending batch can outlive its log file. Replay it before observe
	// opens the current log and replaces the checkpoint.
	saved := readAccessPosition(posPath)
	var retryEnd int64
	if saved.identity != "" {
		if len(saved.batch) > 0 {
			for !postAccessLogBatch(ctx, c, endpoint, saved.batch) {
				log.Warn("access-log forward failed, will retry", "bytes", len(saved.batch))
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
			saved.start = saved.end
		} else {
			retryEnd = saved.end
		}
		// Also migrate committed checkpoints from the identity-first format.
		if err := writeForwardPos(posPath, forwardPos{saved.start, saved.identity}); err != nil {
			log.Warn("cannot persist access-log offset; replaying from start", "path", posPath, "err", err)
			c.ForwardTailOnly = false
		}
	} else if pos := readForwardPos(posPath); pos.id == "" {
		// Older agents stored the frozen end beside a decimal offset.
		retryEnd = readForwardPos(posPath + ".end").offset
	}

	const softBatch = 1 << 20
	var pending accessPosition
	warned := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		// Keep pinning rotations during an outage without rereading pending bytes.
		err := tail.observe(c.ForwardTailOnly)
		if err != nil && !warned {
			log.Warn("cannot open current log; will retry", "path", tail.path, "err", err)
		}
		warned = err != nil
		if len(pending.batch) == 0 {
			batch, err := tail.batch()
			if err != nil {
				log.Warn("cannot read log; will retry", "path", tail.path, "err", err)
				continue
			}
			if len(batch) == 0 {
				continue
			}
			// A legacy boundary may fall inside a line after rotation.
			if n := retryEnd - tail.offset; n > 0 && n < int64(len(batch)) && batch[n-1] == '\n' {
				batch = batch[:n]
			}
			retryEnd = 0
			// Limit transaction size to keep ingestion within the panel's DB budget.
			if len(batch) > softBatch {
				if i := bytes.LastIndexByte(batch[:softBatch], '\n'); i >= 0 {
					batch = batch[:i+1]
				}
			}
			pending = accessPosition{
				identity: tail.files[0].id,
				start:    tail.offset,
				end:      tail.offset + int64(len(batch)),
				batch:    batch,
			}
			if err := pending.write(posPath); err != nil && !tail.warnedPos {
				log.Warn("cannot persist access-log batch; rotation during a restart may lose it", "err", err)
				tail.warnedPos = true
			}
		}
		if !postAccessLogBatch(ctx, c, endpoint, pending.batch) {
			log.Warn("access-log forward failed, will retry", "bytes", len(pending.batch))
			continue
		}
		tail.save(pending.end)
		pending = accessPosition{}
	}
}

type accessPosition struct {
	identity   string
	start, end int64
	batch      []byte
}

// One private atomic replacement covers both the cursor and any pending NDJSON.
func (p accessPosition) write(path string) error {
	// Never reuse a fixed .tmp left with looser permissions by an old agent.
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = fmt.Fprintf(tmp, "%s %d %d\n", p.identity, p.start, p.end)
	if err == nil {
		_, err = tmp.Write(p.batch)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func readAccessPosition(path string) accessPosition {
	raw, err := os.ReadFile(path)
	header, batch, _ := bytes.Cut(raw, []byte("\n"))
	var p accessPosition
	if err != nil || !bytes.ContainsRune(header, ':') {
		return p
	}
	if _, err := fmt.Sscan(string(header), &p.identity, &p.start, &p.end); err != nil || p.start < 0 || p.end < 0 {
		return accessPosition{}
	}
	if len(batch) > 0 && int64(len(batch)) == p.end-p.start {
		p.batch = batch
	}
	return p
}

// forwardPosPath returns where a forwarder persists its read offset. When a
// writable state dir is configured the sidecar lives there (the log volume is
// typically read-only); otherwise it falls back next to the log file (legacy).
func forwardPosPath(stateDir, logPath string) string {
	logPath = filepath.Clean(logPath)
	if stateDir == "" {
		return logPath + ".hpgpos"
	}
	return filepath.Join(stateDir, filepath.Base(logPath)+".hpgpos")
}

// postAccessLogBatch ships one NDJSON batch; returns true on 2xx.
func postAccessLogBatch(ctx context.Context, c config, endpoint string, body []byte) bool {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+c.NodeToken)
	req.Header.Set("Content-Type", "application/x-ndjson")
	resp, err := agentHTTP.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

// corazaAuditEntry is the subset of the coraza-caddy v2 JSON audit log we care
// about. Matches the ACTUAL emitted schema (verified on prod): rule details live
// as a ModSecurity-style text blob in messages[].error_message (data is null and
// message is empty); host is transaction.server_id; unix_timestamp is in
// NANOSECONDS; is_interrupted marks a blocked request.
type corazaAuditEntry struct {
	Transaction struct {
		ID            string `json:"id"`
		Timestamp     string `json:"timestamp"`
		UnixTimestamp int64  `json:"unix_timestamp"`
		ClientIP      string `json:"client_ip"`
		ServerID      string `json:"server_id"`
		IsInterrupted bool   `json:"is_interrupted"`
		Request       struct {
			URI     string              `json:"uri"`
			Headers map[string][]string `json:"headers"`
		} `json:"request"`
	} `json:"transaction"`
	Messages []struct {
		Message      string `json:"message"`
		ErrorMessage string `json:"error_message"`
	} `json:"messages"`
	Interruption *struct {
		Action string `json:"action"`
	} `json:"interruption"`
}

// Coraza writes rule metadata as `[id "941100"]`, `[severity "critical"]`,
// `[msg "..."]` inside the error_message blob; pull the fields back out.
var (
	reCorazaID  = regexp.MustCompile(`\[id "([^"]*)"\]`)
	reCorazaSev = regexp.MustCompile(`\[severity "([^"]*)"\]`)
	reCorazaMsg = regexp.MustCompile(`\[msg "([^"]*)"\]`)
)

func corazaField(re *regexp.Regexp, blob string) string {
	if m := re.FindStringSubmatch(blob); len(m) == 2 {
		return m[1]
	}
	return ""
}

// wafEventPayload is one WAF event sent to the panel.
type wafEventPayload struct {
	TS       string `json:"ts"`
	Severity string `json:"severity"`
	RuleID   string `json:"rule_id"`
	Action   string `json:"action"`
	RemoteIP string `json:"remote_ip"`
	Host     string `json:"host"`
	URI      string `json:"uri"`
	Message  string `json:"message"`
	RouteID  int64  `json:"route_id,omitempty"`
	// TxID is Coraza's per-request transaction id: the panel's replay key, so
	// identical requests in the same second are not collapsed into one event.
	TxID string `json:"tx_id,omitempty"`
}

// corazaSeverity maps a Coraza severity (numeric 0-7 in JSON audit, or the
// textual name) to the panel enum. Levels: 0-2 = EMERGENCY/ALERT/CRITICAL,
// 3 = ERROR, 4 = WARNING, 5-7 = NOTICE/INFO/DEBUG.
func corazaSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "1", "2", "emergency", "alert", "critical":
		return "critical"
	case "3", "error":
		return "high"
	case "4", "warning":
		return "medium"
	default:
		return "low"
	}
}

// firstHeader returns the first value of a header by case-insensitive name.
func firstHeader(h map[string][]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// corazaTS normalizes Coraza's timestamp to RFC3339, which the panel ingest
// requires. Prefers the human timestamp string (unambiguous); falls back to the
// unix field (coraza-caddy emits NANOSECONDS), then to now.
func corazaTS(unixVal int64, s string) string {
	for _, layout := range []string{
		"2006/01/02 15:04:05",
		time.RFC3339,
		"02/Jan/2006:15:04:05 -0700",
	} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	if unixVal > 0 {
		if unixVal > 1_000_000_000_000_000 { // nanoseconds (19 digits)
			return time.Unix(0, unixVal).UTC().Format(time.RFC3339)
		}
		return time.Unix(unixVal, 0).UTC().Format(time.RFC3339)
	}
	return time.Now().UTC().Format(time.RFC3339)
}

// parseCorazaLines decodes NDJSON lines into WAF event payloads; skips malformed
// lines. Per entry it takes the first message carrying a rule id, pulling id /
// severity / msg out of coraza's error_message text blob.
func parseCorazaLines(data []byte) []wafEventPayload {
	var events []wafEventPayload
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var e corazaAuditEntry
		if err := json.Unmarshal(line, &e); err != nil {
			continue
		}
		if len(e.Messages) == 0 {
			continue
		}
		var ruleID, sev, msgText string
		for _, m := range e.Messages {
			blob := m.ErrorMessage
			if blob == "" {
				blob = m.Message
			}
			if id := corazaField(reCorazaID, blob); id != "" {
				ruleID = id
				sev = corazaField(reCorazaSev, blob)
				if msgText = corazaField(reCorazaMsg, blob); msgText == "" {
					msgText = m.Message
				}
				break
			}
		}
		if ruleID == "" {
			continue // panel ingest rejects events without a rule id
		}
		action := "detected"
		if e.Transaction.IsInterrupted || (e.Interruption != nil && e.Interruption.Action != "") {
			action = "blocked"
		}
		ip := e.Transaction.ClientIP
		if host, _, err := net.SplitHostPort(ip); err == nil {
			ip = host
		}
		host := e.Transaction.ServerID
		if host == "" {
			host = firstHeader(e.Transaction.Request.Headers, "host")
		}
		// Cap attacker-influenced fields so every event fits the panel's 1 MiB
		// body limit (wafChunks). The panel stores at most 128/64/255/512 bytes
		// of these anyway; the URI keeps more so the panel can still redact it
		// before its own 512-byte cut.
		events = append(events, wafEventPayload{
			TS:       corazaTS(e.Transaction.UnixTimestamp, e.Transaction.Timestamp),
			Severity: corazaSeverity(sev),
			RuleID:   capBytes(ruleID, 128),
			Action:   action,
			RemoteIP: capBytes(ip, 64),
			Host:     capBytes(host, 255),
			URI:      capBytes(e.Transaction.Request.URI, 4096),
			Message:  capBytes(msgText, 512),
			TxID:     capBytes(e.Transaction.ID, 128),
		})
	}
	return events
}

// capBytes cuts s to at most n bytes without leaving a split rune behind.
func capBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// wafChunks splits events into batches the panel accepts: at most 500 events
// and an encoded body under its 1 MiB cap. Escaping (<, >, & become <...)
// can grow an event 6x, so sizes are measured on the encoded form.
func wafChunks(events []wafEventPayload) [][]wafEventPayload {
	const maxEvents = 500
	const maxBody = 1<<20 - 64 // room for the {"events":[...]} wrapper
	var out [][]wafEventPayload
	start, size := 0, 0
	for i, e := range events {
		b, _ := json.Marshal(e)
		n := len(b) + 1 // + separator
		if i > start && (i-start == maxEvents || size+n > maxBody) {
			out = append(out, events[start:i])
			start, size = i, 0
		}
		size += n
	}
	if start < len(events) {
		out = append(out, events[start:])
	}
	return out
}

// postWAFBatch ships one batch of WAF events to /api/node/waf/events; returns true on 2xx.
func postWAFBatch(ctx context.Context, c config, events []wafEventPayload) bool {
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return false
	}
	endpoint := strings.TrimRight(c.PanelURL, "/") + "/api/node/waf/events"
	// 30s: room for the panel to commit a full 500-event batch; a tighter deadline
	// fired mid-batch and stalled the offset advance.
	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+c.NodeToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := agentHTTP.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

// wafBatchBounds (used by both the WAF and access-log forwarders) decides how
// much of a read buffer to process. It returns the
// length up to and including the last newline (the complete-lines prefix), and
// skip=true when the buffer is a single oversized record (no newline AND the
// read filled the window) that must be discarded so forwarding can't stall.
func wafBatchBounds(buf []byte, atCap bool) (batchLen int, skip bool) {
	if nl := bytes.LastIndexByte(buf, '\n'); nl >= 0 {
		return nl + 1, false
	}
	if atCap {
		return 0, true // full window, no newline: oversized record -> skip
	}
	return 0, false // partial trailing line still being written -> wait
}

func forwardWAFEvents(ctx context.Context, log *slog.Logger, c config) {
	forwardLog(ctx, log, c, c.WAFAuditLogPath, func(batch []byte) int {
		// The panel deduplicates earlier chunks on a partial retry.
		for _, chunk := range wafChunks(parseCorazaLines(batch)) {
			if !postWAFBatch(ctx, c, chunk) {
				return 0
			}
		}
		return len(batch)
	})
}

// geoSyncInterval throttles the GeoIP DB check so it runs ~every 30 min, not
// on every fast poll tick.
const geoSyncInterval = 30 * time.Minute

// geoipDBPath must match internal/geoip.DBPath - the location every Caddy node
// (and its caddy-maxmind-geolocation module) reads the country DB from.
const geoipDBPath = "/data/geoip/GeoLite2-Country.mmdb"

// syncGeoIP compares the panel's GeoIP DB sha256 with the local file and pulls a
// fresh mmdb only when they differ. No-op (debug log) when the panel has none.
func syncGeoIP(ctx context.Context, log *slog.Logger, c config) {
	remoteSHA, ok := fetchGeoIPMeta(ctx, log, c)
	if !ok {
		return
	}
	if remoteSHA == "" {
		log.Debug("geoip: panel has no DB yet")
		return
	}
	// The DB is only useful if Caddy can read it, so the directory must be a
	// volume shared with the caddy container. Creating it inside the agent's
	// own filesystem would "succeed" forever while GeoIP never works (OPS-005).
	if st, err := os.Stat(filepath.Dir(geoipDBPath)); err != nil || !st.IsDir() {
		log.Warn("geoip: target directory missing - mount a volume shared with the caddy container",
			"path", filepath.Dir(geoipDBPath))
		return
	}
	localSHA, _ := fileSHA256(geoipDBPath)
	if localSHA == remoteSHA {
		return // already current
	}
	data, ok := fetchGeoIPMMDB(ctx, log, c)
	if !ok {
		return
	}
	// Verify the panel served what its meta promised before overwriting.
	if got := sha256Hex(data); got != remoteSHA {
		log.Warn("geoip: sha mismatch from panel, skipping write", "want_prefix", geoShaPrefix(remoteSHA), "got_prefix", geoShaPrefix(got))
		return
	}
	if err := writeAtomic(geoipDBPath, data); err != nil {
		log.Warn("geoip: write failed", "err", err)
		return
	}
	log.Info("geoip: updated local DB", "size", len(data), "sha_prefix", geoShaPrefix(remoteSHA))
}

// fetchGeoIPMeta returns the panel's current DB sha256; ok=false on transport error.
func fetchGeoIPMeta(ctx context.Context, log *slog.Logger, c config) (sha string, ok bool) {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	url := strings.TrimRight(c.PanelURL, "/") + "/api/node/geoip/meta"
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+c.NodeToken)
	resp, err := agentHTTP.Do(req)
	if err != nil {
		log.Warn("geoip: meta fetch failed", "err", err)
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Warn("geoip: meta non-200", "code", resp.StatusCode)
		return "", false
	}
	var meta struct {
		SHA256 string `json:"sha256"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&meta); err != nil {
		log.Warn("geoip: meta decode", "err", err)
		return "", false
	}
	return meta.SHA256, true
}

// fetchGeoIPMMDB downloads the raw mmdb bytes from the panel.
func fetchGeoIPMMDB(ctx context.Context, log *slog.Logger, c config) ([]byte, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	url := strings.TrimRight(c.PanelURL, "/") + "/api/node/geoip/mmdb"
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+c.NodeToken)
	resp, err := agentHTTP.Do(req)
	if err != nil {
		log.Warn("geoip: mmdb fetch failed", "err", err)
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Warn("geoip: mmdb non-200", "code", resp.StatusCode)
		return nil, false
	}
	const maxMmdb = 128 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxMmdb))
	if err != nil || len(data) == 0 {
		log.Warn("geoip: mmdb read failed", "err", err)
		return nil, false
	}
	return data, true
}

// fileSHA256 returns the hex sha256 of a file, "" if it doesn't exist.
func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// writeAtomic writes data via a same-dir temp file + fsync + rename so Caddy
// never reads a partial mmdb. Creates /data/geoip (0755) if missing.
func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func geoShaPrefix(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

var statsReportMu sync.Mutex

// reportStats parses `wg show <iface> dump` and POSTs per-peer stats
// (handshake epoch, rx/tx bytes, observed endpoint) plus node-level
// forwarding diagnostics as JSON to /api/node/wg/stats so the panel can show a
// health badge, traffic, AND "provisioned but never connected" peers.
func reportStats(ctx context.Context, log *slog.Logger, c config) {
	// Serialize from sampling through the last chunk. An older sample arriving
	// after a newer one looks like a counter reset. Coalesce overlapping polls.
	if !statsReportMu.TryLock() {
		return
	}
	defer statsReportMu.Unlock()
	out, err := run(ctx, false, "wg", "show", c.Interface, "dump")
	if err != nil {
		return
	}
	var stats []peerStat
	for i, line := range strings.Split(strings.TrimSpace(out), "\n") {
		// First line is the interface itself; peers follow.
		if i == 0 {
			continue
		}
		// dump columns: 0 pubkey, 1 psk, 2 endpoint, 3 allowed_ips,
		// 4 latest_handshake_epoch, 5 rx_bytes, 6 tx_bytes, 7 keepalive.
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		pubkey := fields[0]
		if len(pubkey) != 44 || !strings.HasSuffix(pubkey, "=") {
			continue
		}
		// Report EVERY configured peer, including hs==0 (never handshook), so
		// the panel can flag "provisioned but never connected". The server
		// guards against clobbering a good timestamp with 0.
		hs, _ := strconv.ParseInt(fields[4], 10, 64)
		rx, _ := strconv.ParseInt(fields[5], 10, 64)
		tx, _ := strconv.ParseInt(fields[6], 10, 64)
		ep := fields[2]
		if ep == "(none)" {
			ep = ""
		}
		stats = append(stats, peerStat{Pubkey: pubkey, LastHandshake: hs, RxBytes: rx, TxBytes: tx, Endpoint: ep})
	}
	// Always POST node diagnostics even when no peers are configured, so a
	// blackholed node (ip_forward=0, FORWARD drop) is visible in the panel.
	hh := health.get()
	// Capability signal: this build understands peers[].preshared_key, so the
	// panel may start provisioning PSKs for peers on this node.
	pskOK := true
	hh.PSKSupported = &pskOK
	geoOK := doctorGeoIP().status == statusPass
	hh.GeoIPDBPresent = &geoOK
	// Report wstunnel liveness so the panel only advertises WSS when the node
	// is actually serving it (nil on UDP nodes - not applicable).
	if c.TunnelTransport != "udp" {
		// Healthy only when the server is up AND Caddy's ingress to it works;
		// a running process behind a rejecting host firewall is not serviceable.
		v := wstunnelRunning.Load() && wstunnelIngressOK.Load()
		hh.WstunnelHealthy = &v
	}
	if err := sendStats(ctx, c, hh, stats); err != nil {
		log.Warn("stats report", "err", err)
	}
}

// Each chunk needs the node capabilities because the receiver refreshes
// them on every report, including a diagnostics-only one.
func sendStats(ctx context.Context, c config, hh forwardHealth, stats []peerStat) error {
	if len(hh.LastSetupError) > 512 {
		hh.LastSetupError = hh.LastSetupError[:512]
	}
	for {
		n := min(256, len(stats))
		for {
			body, err := json.Marshal(map[string]any{"stats": stats[:n], "node": hh})
			if err != nil {
				return err
			}
			if len(body) <= 64<<10 {
				if err := postStats(ctx, c, body); err != nil {
					return err
				}
				break
			}
			if n <= 1 {
				return fmt.Errorf("stats record exceeds 64 KiB")
			}
			n /= 2
		}
		stats = stats[n:]
		if len(stats) == 0 {
			return nil
		}
	}
}

func postStats(ctx context.Context, c config, body []byte) error {
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodPost,
		c.PanelURL+"/api/node/wg/stats", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.NodeToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := agentHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("stats report: %s", resp.Status)
	}
	return nil
}

// superviseWstunnel keeps wstunnel server alive; restarts on crash (5s backoff).
// Forwards all incoming WebSocket connections to WG's local UDP port.
func superviseWstunnel(ctx context.Context, log *slog.Logger, c config) {
	bind := "ws://" + c.WstunnelBindAddr + ":" + strconv.Itoa(c.WstunnelPort)
	target := "127.0.0.1:" + c.ListenPort
	defer wstunnelRunning.Store(false)
	for {
		log.Info("starting wstunnel server", "bind", bind, "wg_target", target)
		// Server accepts any upgrade path; the WSS port is already locked to the
		// docker bridge (nft + iptables), so a path restriction adds no real guard.
		cmd := exec.CommandContext(ctx, "wstunnel", "server",
			"--restrict-to", target, bind)
		wstunnelRunning.Store(true)
		out, err := cmd.CombinedOutput()
		wstunnelRunning.Store(false)
		if ctx.Err() != nil {
			return
		}
		log.Warn("wstunnel exited", "err", err, "output", strings.TrimSpace(string(out)))
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// run executes a shell command and returns combined output.
func run(ctx context.Context, dry bool, name string, args ...string) (string, error) {
	if dry {
		return fmt.Sprintf("(dry) %s %s", name, strings.Join(args, " ")), nil
	}
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// writeTemp writes content to a 0600 tempfile and returns the path.
func writeTemp(content string) (string, error) {
	f, err := os.CreateTemp("", "hpg-agent-*.conf")
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		return "", err
	}
	f.Close()
	return f.Name(), nil
}
