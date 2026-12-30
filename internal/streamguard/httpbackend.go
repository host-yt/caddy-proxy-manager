package streamguard

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"

	"modernc.org/sqlite"

	"github.com/host-yt/caddy-proxy-manager/internal/config"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// ErrUnresolved marks a hostname the panel could not resolve. It is a hard
// failure on the write path, but callers whose target is resolved node-side
// (tunnel backends, config emission during a DNS blip) may tolerate exactly
// this one case without losing the deny-set checks that ran before it.
var ErrUnresolved = errors.New("host did not resolve")

// ScreenHTTPBackend is the single fail-closed screen for every tenant-controlled
// HTTP reverse-proxy target: the primary backend, extra upstreams and path-rule
// upstreams all end up as a Caddy `dial`, so they all come through here.
// Customer RFC1918/CGNAT origins stay allowed on purpose; what is refused is
// the control plane itself - the admin API port, managed node and panel
// addresses, and the control-plane mesh. port 0 means "not dialed yet"
// (caller validates it separately) and skips only the port check.
func (t *InfraTargets) ScreenHTTPBackend(ctx context.Context, host string, port int) error {
	_, err := t.PinHTTPBackend(ctx, host, port)
	return err
}

// WithIPv6Preference changes selection only. Both families are still screened.
func (t InfraTargets) WithIPv6Preference(prefer bool) *InfraTargets {
	t.preferV6 = prefer
	return &t
}

// PinHTTPBackend screens like ScreenHTTPBackend and returns the address to
// dial: an IP literal unchanged, a hostname replaced by the address it
// screened to. Dialing the pinned address is what stops a later DNS answer
// from moving an already-approved destination. Several addresses collapse to
// the lowest one in the preferred family so repeated pushes stay byte-identical.
func (t *InfraTargets) PinHTTPBackend(ctx context.Context, host string, port int) (string, error) {
	return t.PinHTTPBackendWithLookup(ctx, host, port, lookupAddrs)
}

// ScreenHTTPTargetLiteral is ScreenHTTPBackend without the DNS step: the deny
// set, the admin API port and IP literals are still enforced. Used at config
// emission for targets that must stay names (resolved on the node) and for
// re-checking an address that was already resolved and pinned.
func (t *InfraTargets) ScreenHTTPTargetLiteral(host string, port int) error {
	_, err := t.PinHTTPBackendWithLookup(context.Background(), host, port, nil)
	return err
}

// PinHTTPBackendWithLookup allows a build to share DNS answers while screening
// every address against the current deny set and port. A nil lookup performs
// only the literal checks.
func (t *InfraTargets) PinHTTPBackendWithLookup(ctx context.Context, host string, port int, lookup func(context.Context, string) ([]netip.Addr, error)) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", nil
	}
	if port != 0 {
		if port < 0 || port > 65535 {
			return "", fmt.Errorf("invalid port %d", port)
		}
		if _, bad := streamDeniedPorts[port]; bad {
			return "", fmt.Errorf("port %d is reserved for the node admin API", port)
		}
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
	if lookup == nil {
		return host, nil
	}
	addrs, err := lookup(ctx, host)
	if err != nil || len(addrs) == 0 {
		return "", fmt.Errorf("%w: %s", ErrUnresolved, host)
	}
	pin := ""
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
		pin = PreferredHTTPAddress(pin, lit, t.preferV6)
	}
	return pin, nil
}

// PreferredHTTPAddress applies the same stable family preference to live
// DNS answers and restored origin pins. Inputs are unmapped IP literals.
func PreferredHTTPAddress(current, candidate string, preferV6 bool) string {
	v6 := strings.Contains(candidate, ":")
	sameFamily := v6 == strings.Contains(current, ":")
	if current == "" || (sameFamily && candidate < current) || (!sameFamily && v6 == preferV6) {
		return candidate
	}
	return current
}

// addEnvInfra denies the control-plane services this process itself talks to.
// They sit on the same bridge as the data plane, so a tenant route pointed at
// them would turn Caddy into a proxy for the panel's own dependencies.
func (t *InfraTargets) addEnvInfra(ctx context.Context, db *sql.DB) {
	cfg := config.LoadUnvalidated()
	redisHost, port, err := net.SplitHostPort(strings.TrimSpace(cfg.Redis.Addr))
	if err != nil {
		redisHost, port = cfg.Redis.Addr, "6379"
	}
	redisPort, err := strconv.Atoi(port)
	if err != nil {
		redisPort = 6379
	}
	// Keep an explicitly configured panel IP reserved on all ports.
	t.Add(cfg.App.PanelInternalHost)
	type service struct {
		host  string
		port  int
		addrs []netip.Addr
	}
	services := []service{
		{cfg.App.PanelInternalHost, cfg.App.PanelInternalPort, nil},
		{redisHost, redisPort, nil},
	}
	// The wizard's live pool can differ from DB_HOST and DB_PORT.
	if addr, known := store.MySQLAddress(db); known {
		if host, port, err := net.SplitHostPort(addr); err == nil {
			dbPort, _ := strconv.Atoi(port)
			services = append(services, service{host, dbPort, nil})
		}
	} else if _, embedded := db.Driver().(*sqlite.Driver); !embedded {
		// Plain sql.Open pools have no endpoint metadata.
		services = append(services, service{cfg.DB.Host, cfg.DB.Port, nil})
	}
	// A slow or absent service must not consume the other lookups' budget.
	var wg sync.WaitGroup
	for i := range services {
		s := &services[i]
		host := strings.TrimSpace(s.host)
		if a, err := netip.ParseAddr(host); err == nil {
			s.addrs = []netip.Addr{a}
			continue
		}
		t.Add(host)
		wg.Go(func() {
			if addrs, err := lookupAddrs(ctx, host); err == nil {
				s.addrs = addrs
			}
		})
	}
	t.AddAdminURL(ctx, os.Getenv("CADDY_ADMIN_URL"))
	wg.Wait()
	for _, s := range services {
		port := s.port
		if port <= 0 || port > 65535 {
			continue
		}
		for _, a := range s.addrs {
			t.addrPorts[netip.AddrPortFrom(a.Unmap(), uint16(port))] = struct{}{}
		}
	}
}
