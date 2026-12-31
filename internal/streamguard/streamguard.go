// Package streamguard screens tenant-controlled proxy destinations (L4 streams
// and HTTP backends) against the control-plane deny set. It lives outside the
// HTTP handlers because emission (config push) must apply the same check as
// the write path.
package streamguard

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

// streamDeniedPorts are ports a tenant stream may never dial anywhere: this
// repo publishes Caddy's UNAUTHENTICATED admin API on 2019.
var streamDeniedPorts = map[int]struct{}{2019: {}}

// IsReservedPort reports whether a port is unavailable on every backend.
func IsReservedPort(port int) bool {
	_, reserved := streamDeniedPorts[port]
	return reserved
}

// InfraTargets is the fail-closed deny set of control-plane and managed-node
// addresses. It is independent of the RFC1918 backend policy, which stays
// permissive because tenants legitimately proxy to private backends.
type InfraTargets struct {
	addrs map[netip.Addr]struct{}
	nets  []netip.Prefix
	hosts map[string]struct{}
	// A control-plane service can share its address with customer backends.
	addrPorts map[netip.AddrPort]struct{}
	checkIP   func(netip.Addr) error
	preferV6  bool
	lookup    func(context.Context, string) ([]netip.Addr, error)
}

// WithStreamLookup lets a build share DNS answers across stream targets.
// Each target still checks every answer against its own port and client.
func (t InfraTargets) WithStreamLookup(lookup func(context.Context, string) ([]netip.Addr, error)) *InfraTargets {
	t.lookup = lookup
	return &t
}

// WithAddressCheck adds per-client policy without changing the shared deny set.
func (t InfraTargets) WithAddressCheck(check func(netip.Addr) error) *InfraTargets {
	t.checkIP = check
	return &t
}

func (t *InfraTargets) checkAddress(host string) error {
	if t.checkIP != nil {
		if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
			return t.checkIP(addr.WithZone("").Unmap())
		}
	}
	return nil
}

// New returns an empty deny set.
func New() *InfraTargets {
	return &InfraTargets{
		addrs:     make(map[netip.Addr]struct{}),
		hosts:     make(map[string]struct{}),
		addrPorts: make(map[netip.AddrPort]struct{}),
	}
}

// adminLookupTimeout bounds the admin-endpoint lookups of one LoadInfraTargets.
const adminLookupTimeout = 2 * time.Second

// AddAdminURL records an admin endpoint URL (a node's api_url,
// CADDY_ADMIN_URL). An IP literal is denied whole; a hostname is denied by
// name and, when it resolves, its addresses on the URL's port - otherwise a
// tenant could dial the same endpoint by address. Resolution is best-effort:
// a name the panel cannot resolve is still denied by name, and failing closed
// here would block every stream save and push on such an install.
func (t *InfraTargets) AddAdminURL(ctx context.Context, raw string) {
	t.AddURLHost(raw)
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return // already denied on every port
	}
	portStr := u.Port()
	if portStr == "" {
		// The scheme's default port is what the admin client dials.
		switch strings.ToLower(u.Scheme) {
		case "http":
			portStr = "80"
		case "https":
			portStr = "443"
		default:
			return
		}
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return
	}
	addrs, err := lookupAddrs(ctx, u.Hostname())
	if err != nil {
		return
	}
	for _, a := range addrs {
		t.addrPorts[netip.AddrPortFrom(a.Unmap(), uint16(port))] = struct{}{}
	}
}

// addCertStore denies the shared certificate store like the panel's Redis:
// a hostname by name, and every address it has on the store's port.
func (t *InfraTargets) addCertStore(ctx context.Context, addr string) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		t.Add(host)
		// Unresolvable stays denied by name only, as for admin URLs.
		addrs, _ = lookupAddrs(ctx, host)
	}
	for _, a := range addrs {
		t.addrPorts[netip.AddrPortFrom(a.Unmap(), uint16(port))] = struct{}{}
	}
}

// blockedAt includes per-port endpoints. Port 0 means no dial yet.
func (t *InfraTargets) blockedAt(host string, port int) bool {
	if t.Blocked(host) {
		return true
	}
	if port <= 0 || port > 65535 {
		return false
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if err != nil {
		return false
	}
	_, bad := t.addrPorts[netip.AddrPortFrom(a.Unmap(), uint16(port))]
	return bad
}

// LoadInfraTargets builds the deny set from the node table and the WireGuard
// control-plane settings. Database errors abort the screen.
func LoadInfraTargets(ctx context.Context, db *sql.DB) (*InfraTargets, error) {
	if db == nil {
		return nil, errors.New("no db")
	}
	t := New()
	// Service DNS must leave the full lookup budget for node admin URLs.
	env := New()
	var pending sync.WaitGroup
	defer pending.Wait()
	lookupCtx, cancel := context.WithTimeout(ctx, adminLookupTimeout)
	defer cancel()
	pending.Go(func() { env.addEnvInfra(lookupCtx, db) })
	rows, err := db.QueryContext(ctx,
		`SELECT CASE WHEN approved_at IS NOT NULL THEN COALESCE(public_ip,'') ELSE '' END,
		        COALESCE(wg_ip,''), COALESCE(api_url,''),
		        CASE WHEN approved_at IS NOT NULL THEN COALESCE(public_hostname,'') ELSE '' END,
		        COALESCE(tunnel_subnet,'')
		   FROM caddy_nodes`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var publicIP, wgIP, apiURL, publicHost, tunnelSubnet string
		if err := rows.Scan(&publicIP, &wgIP, &apiURL, &publicHost, &tunnelSubnet); err != nil {
			return nil, err
		}
		t.Add(publicIP)
		t.Add(wgIP)
		t.Add(publicHost)
		t.AddAdminURL(lookupCtx, apiURL)
		t.AddTunnelGateway(tunnelSubnet)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	srows, err := db.QueryContext(ctx,
		"SELECT `key`, value FROM settings WHERE `key` IN ('wireguard.subnet','wireguard.control_ip','certstore.redis_addr')")
	if err != nil {
		return nil, err
	}
	defer srows.Close()
	for srows.Next() {
		var k, v string
		if err := srows.Scan(&k, &v); err != nil {
			return nil, err
		}
		v = strings.TrimSpace(v)
		switch k {
		case "certstore.redis_addr":
			// The nodes' certificate store holds every private key.
			t.addCertStore(lookupCtx, v)
		case "wireguard.control_ip":
			t.Add(v)
		case "wireguard.subnet":
			// Whole control-plane mesh: node admin APIs bind their wg_ip here.
			if p, err := netip.ParsePrefix(v); err == nil {
				t.AddPrefix(p)
			}
		}
	}
	if err := srows.Err(); err != nil {
		return nil, err
	}
	pending.Wait()
	maps.Copy(t.hosts, env.hosts)
	maps.Copy(t.addrs, env.addrs)
	maps.Copy(t.addrPorts, env.addrPorts)
	return t, nil
}

// Add records an IP literal or a hostname.
func (t *InfraTargets) Add(v string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return
	}
	if a, err := netip.ParseAddr(v); err == nil {
		t.addrs[a.Unmap()] = struct{}{}
		return
	}
	t.hosts[strings.ToLower(strings.TrimSuffix(v, "."))] = struct{}{}
}

// AddPrefix records a whole denied network.
func (t *InfraTargets) AddPrefix(p netip.Prefix) {
	t.nets = append(t.nets, p.Masked())
}

// AddURLHost records the host part of a stored URL such as api_url.
func (t *InfraTargets) AddURLHost(raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		t.Add(u.Hostname())
		return
	}
	t.Add(raw)
}

// AddTunnelGateway denies the node's own address inside a customer tunnel
// subnet (the .1 bridge); tenant peer addresses in that subnet stay allowed.
func (t *InfraTargets) AddTunnelGateway(subnet string) {
	subnet = strings.TrimSpace(subnet)
	if subnet == "" {
		return
	}
	p, err := netip.ParsePrefix(subnet)
	if err != nil {
		return
	}
	base := p.Masked().Addr()
	t.addrs[base.Unmap()] = struct{}{}
	if gw := base.Next(); gw.IsValid() {
		t.addrs[gw.Unmap()] = struct{}{}
	}
}

// Blocked reports whether host (IP literal or hostname) hits the deny set.
func (t *InfraTargets) Blocked(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	if _, ok := t.hosts[host]; ok {
		return true
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if _, ok := t.addrs[a]; ok {
		return true
	}
	for _, p := range t.nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ScreenTarget applies the infrastructure deny rules to one resolved stream
// destination. hosts must already carry every address the target resolves to,
// so a hostname cannot smuggle a node address past the check.
func (t *InfraTargets) ScreenTarget(port int, hosts ...string) error {
	if _, bad := streamDeniedPorts[port]; bad {
		return fmt.Errorf("port %d is reserved for the node admin API", port)
	}
	for _, h := range hosts {
		if err := t.checkAddress(h); err != nil {
			return err
		}
		if t.blockedAt(h, port) {
			return fmt.Errorf("%s is a managed node or control-plane address", h)
		}
	}
	return nil
}

// lookupAddrs is swappable in tests; production always uses the system resolver.
var lookupAddrs = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// ScreenAndPin validates one stream destination and returns the literal address
// to dial. The lookup happens exactly ONCE and every answer is checked against
// both the generic SSRF policy and the infra deny set, so a DNS answer that
// alternates between a safe and an internal address cannot be pinned.
func (t *InfraTargets) ScreenAndPin(ctx context.Context, host string, port int) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", errors.New("empty host")
	}
	if port <= 0 || port > 65535 {
		return "", fmt.Errorf("invalid port %d", port)
	}
	if _, bad := streamDeniedPorts[port]; bad {
		return "", fmt.Errorf("port %d is reserved for the node admin API", port)
	}
	if t.blockedAt(host, port) {
		return "", fmt.Errorf("%s is a managed node or control-plane address", host)
	}
	if err := t.checkAddress(host); err != nil {
		return "", err
	}
	if ip := net.ParseIP(host); ip != nil {
		if security.IsDangerousProxyBackend(ip) {
			return "", fmt.Errorf("address %s is not allowed", host)
		}
		return host, nil
	}
	lookup := t.lookup
	if lookup == nil {
		lookup = lookupAddrs
	}
	addrs, err := lookup(ctx, host)
	if err != nil || len(addrs) == 0 {
		return "", fmt.Errorf("%w: %s", ErrUnresolved, host)
	}
	for _, a := range addrs {
		if t.checkIP != nil {
			if err := t.checkIP(a.WithZone("").Unmap()); err != nil {
				return "", err
			}
		}
		lit := a.Unmap().String()
		if security.IsDangerousProxyBackend(net.IP(a.Unmap().AsSlice())) {
			return "", fmt.Errorf("host %s resolves to a blocked address", host)
		}
		if t.blockedAt(lit, port) {
			return "", fmt.Errorf("host %s resolves to %s, a managed node or control-plane address", host, lit)
		}
	}
	// Pin from the validated set: Caddy re-resolves at dial time otherwise,
	// which would leave a DNS-rebinding window after validation.
	return addrs[0].Unmap().String(), nil
}

// ScreenAndPinAddress is ScreenAndPin over a "host:port" literal, returning the
// pinned "ip:port" to emit.
func (t *InfraTargets) ScreenAndPinAddress(ctx context.Context, addr string) (string, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" {
		return "", fmt.Errorf("invalid address %q", addr)
	}
	port, perr := strconv.Atoi(portStr)
	if perr != nil || port <= 0 || port > 65535 {
		return "", fmt.Errorf("invalid port in %q", addr)
	}
	pinned, err := t.ScreenAndPin(ctx, host, port)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(pinned, strconv.Itoa(port)), nil
}
