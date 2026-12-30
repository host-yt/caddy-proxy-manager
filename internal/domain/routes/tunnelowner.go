package routes

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

var ErrForeignTunnel = errors.New("tunnel address does not belong to this client")

// The same address can be allocated independently on different nodes.
// Zero marks conflicting allocations in the selected set of nodes.
type tunnelOwners map[netip.Addr]int64

func tunnelAddr(host string) netip.Addr {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.WithZone("").Unmap()
	}
	// Legacy IPv4 parsers allow one to four components. The final
	// component fills all remaining bytes.
	if host == "" || host[0] < '0' || host[0] > '9' {
		return netip.Addr{}
	}
	parts := strings.SplitN(host, ".", 5)
	if len(parts) > 4 {
		return netip.Addr{}
	}
	var ip [4]byte
	for i, part := range parts {
		width := 1
		if i == len(parts)-1 {
			width = 4 - i
		}
		base := 10
		if strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X") {
			base, part = 16, part[2:]
		} else if strings.HasPrefix(part, "0") {
			base = 8
		}
		v, err := strconv.ParseUint(part, base, 8*width)
		if err != nil {
			return netip.Addr{}
		}
		for j := i + width - 1; j >= i; j-- {
			ip[j] = byte(v & 255)
			v >>= 8
		}
	}
	return netip.AddrFrom4(ip)
}

func sameTunnelAddr(host, peer string) bool {
	a := tunnelAddr(peer)
	return a.IsValid() && tunnelAddr(host) == a
}

// Revoked peers count until the node drops their allocation.
func loadTunnelOwners(ctx context.Context, db *sql.DB, query string, args ...any) (tunnelOwners, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	owners := tunnelOwners{}
	for rows.Next() {
		var ip sql.NullString
		var client int64
		if err := rows.Scan(&ip, &client); err != nil {
			return nil, err
		}
		if a := tunnelAddr(ip.String); a.IsValid() {
			if prev, ok := owners[a]; ok && prev != client {
				client = 0
			}
			owners[a] = client
		}
	}
	return owners, rows.Err()
}

func nodeTunnelOwners(ctx context.Context, db *sql.DB, nodeID int64) (tunnelOwners, error) {
	return loadTunnelOwners(ctx, db,
		`SELECT assigned_ip, client_id FROM customer_wg_peer WHERE node_id = ?`, nodeID)
}

var tunnelLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// Check the actual pin when available. Names that stay names must pass for
// every address the panel sees, even when a node also resolves them.
func (owners tunnelOwners) check(ctx context.Context, clientID int64, host string) error {
	host = strings.TrimSpace(host)
	if len(owners) == 0 || host == "" {
		return nil
	}
	addrs := []netip.Addr{tunnelAddr(host)}
	if !addrs[0].IsValid() {
		ctx, cancel := context.WithTimeout(ctx, pinLookupTimeout)
		defer cancel()
		var err error
		addrs, err = tunnelLookup(ctx, host)
		if err != nil || len(addrs) == 0 {
			return streamguard.ErrUnresolved
		}
	}
	for _, a := range addrs {
		if owner, ok := owners[a.WithZone("").Unmap()]; ok && (owner == 0 || owner != clientID) {
			return ErrForeignTunnel
		}
	}
	return nil
}

// CheckServiceBackend covers a prospective group as well as existing placements.
// For a new service pass a zero serviceID. A zero groupID keeps the current group.
func CheckServiceBackend(ctx context.Context, db *sql.DB, serviceID, groupID, clientID int64, host string) error {
	owners, err := loadTunnelOwners(ctx, db,
		`SELECT assigned_ip, client_id FROM customer_wg_peer WHERE node_id IN (
		   SELECT id FROM caddy_nodes WHERE node_group_id = COALESCE(NULLIF(?, 0),
		     (SELECT node_group_id FROM services WHERE id = ?))
		   UNION SELECT caddy_node_id FROM routes WHERE service_id = ?
		   UNION SELECT rna.node_id FROM route_node_assignments rna
		     JOIN routes r ON r.id = rna.route_id WHERE r.service_id = ?
		   UNION SELECT caddy_node_id FROM stream_routes WHERE service_id = ?
		 )`, groupID, serviceID, serviceID, serviceID, serviceID)
	if err != nil {
		return err
	}
	return owners.check(ctx, clientID, host)
}

func ServiceBackendIsForeignTunnel(ctx context.Context, db *sql.DB, serviceID, clientID int64, backend string) (bool, error) {
	err := CheckServiceBackend(ctx, db, serviceID, 0, clientID, backend)
	if errors.Is(err, ErrForeignTunnel) {
		return true, nil
	}
	return false, err
}
