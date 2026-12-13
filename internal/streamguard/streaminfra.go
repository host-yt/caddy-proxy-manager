package streamguard

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// LoadStreamInfraTargets extends the shared deny set with resolved node and
// panel addresses and the raw Caddy admin listener port. The panel dials the
// registered api_url, which can point to an agent proxy on a different port
// from Caddy's listener. The bind override is reserved fleet-wide, like 2019.
func LoadStreamInfraTargets(ctx context.Context, db *sql.DB, adminListen string) (*InfraTargets, error) {
	admin := &streamAdminTargets{hosts: make(map[string]struct{})}
	if err := admin.addURL(os.Getenv("CADDY_ADMIN_URL")); err != nil {
		return nil, err
	}
	admin.addHost(os.Getenv("APP_INTERNAL_HOST"))
	if err := admin.addListener(adminListen); err != nil {
		return nil, err
	}
	return loadInfraTargets(ctx, db, admin)
}

type streamAdminTargets struct {
	hosts map[string]struct{}
	port  int
}

func (a *streamAdminTargets) addHost(host string) {
	if host = strings.ToLower(strings.TrimSpace(host)); host != "" {
		a.hosts[host] = struct{}{}
	}
}

func (a *streamAdminTargets) addURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	// Match the socket forms accepted by the admin client. These endpoints
	// cannot be named by a stream's host:port target.
	for _, prefix := range []string{"unix://", "unix:"} {
		if strings.HasPrefix(strings.ToLower(raw), prefix) {
			if len(raw) == len(prefix) {
				return errors.New("empty admin socket path")
			}
			return nil
		}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("invalid admin endpoint URL")
	}
	// Block the address on every port. The URL may point at a proxy (including
	// one on 80/443), so its port alone does not identify infrastructure.
	a.addHost(u.Hostname())
	return nil
}

func (a *streamAdminTargets) addListener(raw string) error {
	if raw == "" {
		return nil // defaultAdminPort is already reserved
	}
	listen := raw
	if network, address, ok := strings.Cut(raw, "/"); ok {
		switch strings.ToLower(strings.TrimSpace(network)) {
		case "unix", "unixpacket":
			if address != "" && !strings.ContainsAny(raw, "{}") {
				return nil
			}
			return errors.New("invalid admin socket listener")
		case "", "tcp", "tcp4", "tcp6":
			listen = address
		default:
			return errors.New("cannot identify admin listener network")
		}
	}
	host, port, err := net.SplitHostPort(listen)
	// Caddy requires a single listener address; it accepts N-N as N.
	if start, end, ok := strings.Cut(port, "-"); ok && start == end {
		port = start
	}
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 || strings.ContainsAny(raw, "{}") {
		return errors.New("cannot identify admin listener address and port")
	}
	a.port = int(n)
	a.addHost(host)
	return nil
}

func (a *streamAdminTargets) apply(ctx context.Context, t *InfraTargets) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	t.adminPort = a.port
	for host := range a.hosts {
		t.Add(host)
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		addrs, err := lookupAddrs(ctx, host)
		if err != nil {
			return fmt.Errorf("resolve protected stream host %q: %w", host, err)
		}
		if len(addrs) == 0 {
			return fmt.Errorf("protected stream host %q resolved to no addresses", host)
		}
		for _, addr := range addrs {
			t.Add(addr.String())
		}
	}
	return nil
}
