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
type tunnelOwners struct {
	peers   map[netip.Addr]int64
	subnets map[netip.Prefix]bool
	enabled bool
	origins *sql.DB
}

func (owners *tunnelOwners) active() bool {
	return owners != nil && (len(owners.peers) > 0 || len(owners.subnets) > 0)
}

func (owners *tunnelOwners) reserved(a netip.Addr) bool {
	if owners == nil || !a.IsValid() {
		return false
	}
	if _, ok := owners.peers[a]; ok {
		return true
	}
	for prefix := range owners.subnets {
		if prefix.Contains(a) {
			return true
		}
	}
	return false
}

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

// Service writes may already hold SQLite's only connection in a transaction.
type tunnelQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// Revoked peers count until the node drops their allocation.
func loadTunnelOwners(ctx context.Context, db tunnelQuerier, query string, args ...any) (*tunnelOwners, error) {
	rows, err := db.QueryContext(ctx, `SELECT n.tunnel_subnet, n.tunnel_enabled, p.assigned_ip, p.client_id
		FROM caddy_nodes n LEFT JOIN customer_wg_peer p ON p.node_id = n.id WHERE `+query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	owners := &tunnelOwners{peers: make(map[netip.Addr]int64), subnets: make(map[netip.Prefix]bool)}
	for rows.Next() {
		var ip, subnet sql.NullString
		var enabled bool
		var owner sql.NullInt64
		if err := rows.Scan(&subnet, &enabled, &ip, &owner); err != nil {
			return nil, err
		}
		owners.enabled = owners.enabled || enabled
		if subnet.String != "" {
			if p, err := netip.ParsePrefix(strings.TrimSpace(subnet.String)); err == nil {
				if p.Addr().Is4In6() && p.Bits() >= 96 {
					p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
				}
				owners.subnets[p.Masked()] = true
			}
		}
		if a := tunnelAddr(ip.String); a.IsValid() {
			client := owner.Int64
			if prev, ok := owners.peers[a]; ok && prev != client {
				client = 0
			}
			owners.peers[a] = client
		}
	}
	return owners, rows.Err()
}

func nodeTunnelOwners(ctx context.Context, db tunnelQuerier, nodeID int64) (*tunnelOwners, error) {
	return loadTunnelOwners(ctx, db, `n.id = ?`, nodeID)
}

// StreamTargets checks all DNS answers in the same lookup that pins the dial.
func StreamTargets(ctx context.Context, db *sql.DB, infra *streamguard.InfraTargets, nodeID, clientID int64) (*streamguard.InfraTargets, error) {
	owners, err := nodeTunnelOwners(ctx, db, nodeID)
	if err != nil {
		return nil, err
	}
	return owners.streamTargets(infra, clientID), nil
}

func (owners *tunnelOwners) streamTargets(infra *streamguard.InfraTargets, clientID int64) *streamguard.InfraTargets {
	return infra.WithAddressCheck(func(a netip.Addr) error {
		return owners.checkAddrs(clientID, []netip.Addr{a})
	})
}

// CheckStoredTunnelAddress skips names so inventory never queries tenant DNS.
func CheckStoredTunnelAddress(ctx context.Context, db *sql.DB, nodeID, clientID int64, host string) error {
	if a := tunnelAddr(host); a.IsValid() {
		return CheckNodeBackends(ctx, db, nodeID, clientID, a.String())
	}
	return nil
}

// CheckNodeBackends checks a stream's pinned destinations on its serving node.
func CheckNodeBackends(ctx context.Context, db *sql.DB, nodeID, clientID int64, hosts ...string) error {
	owners, err := nodeTunnelOwners(ctx, db, nodeID)
	if err != nil {
		return err
	}
	for _, host := range hosts {
		if err := owners.check(ctx, clientID, host); err != nil {
			return err
		}
	}
	return nil
}

var tunnelLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

type hostLookup func(context.Context, string) ([]netip.Addr, error)

func lookupTunnelHost(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, pinLookupTimeout)
	defer cancel()
	return tunnelLookup(ctx, host)
}

func (owners *tunnelOwners) check(ctx context.Context, clientID int64, host string) error {
	return owners.checkHost(ctx, lookupTunnelHost, clientID, host)
}

// Check the actual pin when available. Names that stay names must pass for
// every address the panel sees, even when a node also resolves them.
func (owners *tunnelOwners) checkHost(ctx context.Context, lookup hostLookup, clientID int64, host string) error {
	host = strings.TrimSpace(host)
	if !owners.active() || host == "" {
		return nil
	}
	addrs := []netip.Addr{tunnelAddr(host)}
	if !addrs[0].IsValid() {
		var err error
		addrs, err = lookup(ctx, host)
		if err != nil || len(addrs) == 0 {
			return streamguard.ErrUnresolved
		}
	}
	return owners.checkAddrs(clientID, addrs)
}

func (owners *tunnelOwners) checkAddrs(clientID int64, addrs []netip.Addr) error {
	for _, a := range addrs {
		a = a.WithZone("").Unmap()
		if owners.reserved(a) && (clientID <= 0 || owners.peers[a] != clientID) {
			return ErrForeignTunnel
		}
	}
	return nil
}

type bindingMode uint8

const (
	newBinding bindingMode = iota
	existingBinding
)

// checkTunnelPlacement returns the selected address used for override
// deduplication. Each placement dials its own member, whose allocation can
// conflict only with another client on that same node. As in the builder,
// a revoked base can still identify an existing binding's HA group.
func checkTunnelPlacement(ctx context.Context, db tunnelQuerier, clientID, peerID int64, nodes []int64, mode bindingMode) (string, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT p_base.assigned_ip, p_use.node_id, p_use.assigned_ip, other.assigned_ip
		  FROM customer_wg_peer p_base
		  JOIN customer_wg_peer p_use ON p_use.client_id = p_base.client_id
		   AND p_use.status <> 'revoked'
		   AND (p_use.id = p_base.id OR p_use.peer_group_id = p_base.peer_group_id)
		  LEFT JOIN customer_wg_peer other ON other.node_id = p_use.node_id
		   AND other.client_id <> p_use.client_id
		 WHERE p_base.id = ? AND p_base.client_id = ?
		   AND (? OR p_base.status <> 'revoked')`, peerID, clientID, mode == existingBinding)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	covered := make(map[int64]bool, len(nodes))
	for _, id := range nodes {
		covered[id] = false
	}
	var base string
	for rows.Next() {
		var nodeID int64
		var local string
		var other sql.NullString
		if err := rows.Scan(&base, &nodeID, &local, &other); err != nil {
			return "", err
		}
		if _, placed := covered[nodeID]; !placed {
			continue
		}
		if !tunnelAddr(local).IsValid() {
			return "", ErrTunnelNotOnNode
		}
		if sameTunnelAddr(other.String, local) {
			return "", ErrForeignTunnel
		}
		covered[nodeID] = true
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	for _, ok := range covered {
		if !ok {
			return "", ErrTunnelNotOnNode
		}
	}
	return base, nil
}

// HostEditTargets separates the backend that can follow a local tunnel member
// from independent addresses that stay the same on every copy of the route.
type HostEditTargets struct {
	Backend         string
	PeerID          int64
	ResolveNodeSide bool
	OtherHosts      []string
	OtherPeerIDs    []int64
}

// CheckHostEditTargets uses the existing placements, including fan-out nodes
// outside the service's current group. A sibling route may be placed elsewhere.
func (s *Service) CheckHostEditTargets(ctx context.Context, routeID, clientID int64, targets HostEditTargets) error {
	if targets.PeerID > 0 || len(targets.OtherPeerIDs) > 0 {
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		nodes, err := routeNodes(ctx, tx, clientID, routeID)
		// Release the placement locks and SQLite's connection before querying peers.
		_ = tx.Rollback()
		if err != nil {
			return err
		}
		if targets.PeerID > 0 {
			base, err := checkTunnelPlacement(ctx, s.DB, clientID, targets.PeerID, nodes, newBinding)
			if err != nil {
				return err
			}
			if sameTunnelAddr(targets.Backend, base) || tunnelBackendDial(false, targets.ResolveNodeSide, targets.Backend, base) != targets.Backend {
				targets.Backend = ""
			}
		}
		for _, peerID := range targets.OtherPeerIDs {
			if peerID != targets.PeerID {
				if _, err := checkTunnelPlacement(ctx, s.DB, clientID, peerID, nodes, newBinding); err != nil {
					return err
				}
			}
		}
	}
	if targets.Backend == "" && len(targets.OtherHosts) == 0 {
		return nil
	}
	owners, err := loadTunnelOwners(ctx, s.DB,
		`n.id IN (
		   SELECT caddy_node_id FROM routes WHERE id = ?
		   UNION SELECT node_id FROM route_node_assignments WHERE route_id = ?
		 )`, routeID, routeID)
	if err != nil {
		return err
	}
	lookup := newBuildLookup()
	for _, host := range append(targets.OtherHosts, targets.Backend) {
		err := owners.checkHost(ctx, lookup, clientID, host)
		if err != nil && (!targets.ResolveNodeSide || !errors.Is(err, streamguard.ErrUnresolved)) {
			return err
		}
	}
	return nil
}

// CheckNewHostBackend checks the bookkeeping service before insertion. Only
// the selected peer's own address stands for a different address per node.
// Create repeats the placement check because capacity may have changed.
func CheckNewHostBackend(ctx context.Context, db *sql.DB, groupID, clientID, peerID int64, host string) error {
	if peerID > 0 {
		_, nodes, _, err := nodePlacement(ctx, db, groupID)
		if err != nil {
			return err
		}
		base, err := checkTunnelPlacement(ctx, db, clientID, peerID, nodes, newBinding)
		if err != nil {
			return err
		}
		if sameTunnelAddr(host, base) {
			return nil
		}
	}
	return CheckServiceBackend(ctx, db, 0, groupID, clientID, host)
}

// CheckServiceBackend covers a prospective group as well as existing placements.
// For a new service pass a zero serviceID. A zero groupID keeps the current group.
func CheckServiceBackend(ctx context.Context, db tunnelQuerier, serviceID, groupID, clientID int64, host string) error {
	return checkServiceBackend(ctx, db, serviceID, groupID, clientID, host, lookupTunnelHost)
}

func checkServiceBackend(ctx context.Context, db tunnelQuerier, serviceID, groupID, clientID int64, host string, lookup hostLookup) error {
	if serviceID == 0 {
		owners, err := loadTunnelOwners(ctx, db,
			`n.node_group_id = ?`, groupID)
		if err != nil {
			return err
		}
		return owners.checkHost(ctx, lookup, clientID, host)
	}
	owners, err := loadTunnelOwners(ctx, db,
		`n.node_group_id = COALESCE(NULLIF(?, 0), (SELECT node_group_id FROM services WHERE id = ?))
		 OR n.id IN (SELECT caddy_node_id FROM routes WHERE service_id = ?
		   UNION SELECT rna.node_id FROM route_node_assignments rna
		     JOIN routes r ON r.id = rna.route_id WHERE r.service_id = ?
		   UNION SELECT caddy_node_id FROM stream_routes WHERE service_id = ?
		 )`, groupID, serviceID, serviceID, serviceID, serviceID)
	if err != nil {
		return err
	}
	return owners.checkHost(ctx, lookup, clientID, host)
}

func ServiceBackendIsForeignTunnel(ctx context.Context, db *sql.DB, serviceID, clientID int64, backend string) (bool, error) {
	err := CheckServiceBackend(ctx, db, serviceID, 0, clientID, backend)
	if errors.Is(err, ErrForeignTunnel) {
		return true, nil
	}
	return false, err
}
