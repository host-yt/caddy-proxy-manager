package routes

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

var ErrForeignTunnel = errors.New("tunnel address does not belong to this client")

// OperatorClientsSQL identifies the owner, never the actor making the change.
// A reseller can provision a self-client on the same plan as the operator.
const OperatorClientsSQL = `SELECT c.id FROM clients c JOIN users u ON u.id = c.user_id
 WHERE u.role = 'super_admin' AND u.reseller_id IS NULL AND c.reseller_id IS NULL
 AND COALESCE(u.is_restricted, 0) = 0`

// The same address can be allocated independently on different nodes.
// Zero marks conflicting allocations in the selected set of nodes.
type tunnelOwners struct {
	peers     map[netip.Addr]int64
	subnets   map[netip.Prefix]bool
	operators map[int64]bool
	enabled   bool
	origins   *sql.DB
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

// SamePeerAddress compares normalized numeric addresses, including mapped IPv4.
func SamePeerAddress(host, peer string) bool {
	a := tunnelAddr(peer)
	return a.IsValid() && tunnelAddr(host) == a
}

// Service writes may already hold SQLite's only connection in a transaction.
type tunnelQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// Revoked peers count until the node drops their allocation.
func loadTunnelOwners(ctx context.Context, db tunnelQuerier, candidateID int64, query string, args ...any) (*tunnelOwners, error) {
	rows, err := db.QueryContext(ctx, `SELECT n.id, n.tunnel_subnet, n.tunnel_enabled, p.assigned_ip, p.client_id
		FROM caddy_nodes n LEFT JOIN customer_wg_peer p ON p.node_id = n.id WHERE `+query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	owners := &tunnelOwners{peers: make(map[netip.Addr]int64), subnets: make(map[netip.Prefix]bool)}
	seen := make(map[int64]bool)
	for rows.Next() {
		var nodeID int64
		var ip, subnet sql.NullString
		var enabled bool
		var owner sql.NullInt64
		if err := rows.Scan(&nodeID, &subnet, &enabled, &ip, &owner); err != nil {
			return nil, err
		}
		owners.enabled = owners.enabled || enabled
		if raw := strings.TrimSpace(subnet.String); raw != "" && !seen[nodeID] {
			seen[nodeID] = true
			if p, err := netip.ParsePrefix(raw); err != nil {
				slog.Warn("ignoring invalid tunnel subnet", "node_id", nodeID, "subnet", raw, "err", err)
			} else {
				if p.Addr().Is4In6() && p.Bits() >= 96 {
					p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
				}
				owners.subnets[p.Masked()] = true
			}
		}
		if ip.Valid {
			a, err := netip.ParseAddr(strings.TrimSpace(ip.String))
			if err != nil {
				return nil, fmt.Errorf("invalid tunnel address: %w", err)
			}
			a = a.WithZone("").Unmap()
			client := owner.Int64
			if prev, ok := owners.peers[a]; ok && prev != client {
				// A service needs one candidate. A concrete route must
				// pass on every serving node, including fan-out copies.
				if candidateID > 0 && (prev == candidateID || client == candidateID) {
					client = candidateID
				} else {
					client = 0
				}
			}
			owners.peers[a] = client
		}
	}
	if err := rows.Err(); err != nil || len(owners.peers) == 0 {
		return owners, err
	}
	ops, err := db.QueryContext(ctx, OperatorClientsSQL)
	if err != nil {
		return nil, err
	}
	defer ops.Close()
	owners.operators = make(map[int64]bool)
	for ops.Next() {
		var id int64
		if err := ops.Scan(&id); err != nil {
			return nil, err
		}
		owners.operators[id] = true
	}
	return owners, ops.Err()
}

func nodeTunnelOwners(ctx context.Context, db tunnelQuerier, nodeID int64) (*tunnelOwners, error) {
	return loadTunnelOwners(ctx, db, 0, `n.id = ?`, nodeID)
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
		if !owners.reserved(a) {
			continue
		}
		owner, allocated := owners.peers[a]
		if !allocated || clientID <= 0 || (owner != clientID && !owners.operators[clientID]) {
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
		 WHERE p_base.id = ? AND (p_base.client_id = ? OR ? IN (`+OperatorClientsSQL+`))
		   AND (? OR p_base.status <> 'revoked')`, peerID, clientID, clientID, mode == existingBinding)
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
		if SamePeerAddress(other.String, local) {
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

// HostEditPeers keeps the three bindings distinct even when they share an ID.
type HostEditPeers struct {
	Backend, SSO, DNS int64
}

// HostEditTargets separates the backend that can follow a local tunnel member
// from independent addresses that stay the same on every copy of the route.
type HostEditTargets struct {
	Backend         string
	Peers, Stored   HostEditPeers
	ResolveNodeSide bool
	OtherHosts      []string
}

func routeTunnelOwners(ctx context.Context, db *sql.DB, routeID int64) (*tunnelOwners, error) {
	return loadTunnelOwners(ctx, db, 0,
		`n.id IN (
		   SELECT caddy_node_id FROM routes WHERE id = ?
		   UNION SELECT node_id FROM route_node_assignments WHERE route_id = ?
		 )`, routeID, routeID)
}

// HostEditInfra applies ownership to the same answers as the infrastructure screen.
func HostEditInfra(ctx context.Context, db *sql.DB, infra *streamguard.InfraTargets, routeID, clientID int64) (*streamguard.InfraTargets, error) {
	owners, err := routeTunnelOwners(ctx, db, routeID)
	if err != nil {
		return nil, err
	}
	return owners.streamTargets(infra, clientID), nil
}

// CheckHostEditTargets uses the existing placements, including fan-out nodes
// outside the service's current group. A sibling route may be placed elsewhere.
func (s *Service) CheckHostEditTargets(ctx context.Context, routeID, clientID int64, targets HostEditTargets) error {
	peers, stored := targets.Peers, targets.Stored
	if peers.Backend > 0 || peers.SSO > 0 || peers.DNS > 0 {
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
		check := func(id, previous int64) (string, error) {
			if id <= 0 {
				return "", nil
			}
			mode := newBinding
			if id == previous {
				mode = existingBinding
			}
			return checkTunnelPlacement(ctx, s.DB, clientID, id, nodes, mode)
		}
		if peers.Backend > 0 {
			base, err := check(peers.Backend, stored.Backend)
			if err != nil {
				return err
			}
			if SamePeerAddress(targets.Backend, base) || (targets.ResolveNodeSide && !tunnelAddr(targets.Backend).IsValid()) ||
				tunnelBackendDial(false, targets.ResolveNodeSide, targets.Backend, base) != targets.Backend {
				targets.Backend = ""
			}
		}
		if _, err := check(peers.SSO, stored.SSO); err != nil {
			return err
		}
		if _, err := check(peers.DNS, stored.DNS); err != nil {
			return err
		}
	}
	if targets.Backend == "" && len(targets.OtherHosts) == 0 {
		return nil
	}
	owners, err := routeTunnelOwners(ctx, s.DB, routeID)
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
		if SamePeerAddress(host, base) {
			return nil
		}
	}
	return CheckServiceBackend(ctx, db, 0, groupID, clientID, host)
}

// CheckServiceBackend requires a candidate in the prospective group and
// checks every placement that inherits the service backend independently.
// For a new service pass a zero serviceID. A zero groupID keeps the current group.
// Service edits use PrepareServiceUpdate and CheckServiceUpdate to keep pool
// lookups out of the transaction.
func CheckServiceBackend(ctx context.Context, db tunnelQuerier, serviceID, groupID, clientID int64, host string) error {
	return checkServiceBackend(ctx, db, serviceID, groupID, clientID, host, newBuildLookup())
}

func checkServiceBackend(ctx context.Context, db tunnelQuerier, serviceID, groupID, clientID int64, host string, lookup hostLookup) error {
	if serviceID == 0 {
		owners, err := loadTunnelOwners(ctx, db, clientID,
			`n.node_group_id = ?`, groupID)
		if err != nil {
			return err
		}
		return owners.screenService(ctx, lookup, clientID, host)
	}
	return checkServiceUpdate(ctx, db, serviceID, groupID, clientID, host, lookup, nil)
}

// PrepareServiceUpdate screens the proposed IP and resolves pool names
// where a route must use the pool to avoid a rejected fallback.
func PrepareServiceUpdate(ctx context.Context, db *sql.DB, serviceID, clientID int64, host string) (*PlacementDNS, error) {
	infra, err := streamguard.LoadInfraTargets(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("backend screening unavailable: %w", err)
	}
	if err := infra.ScreenHTTPBackend(ctx, host, 0); err != nil {
		return nil, err
	}
	answers := &PlacementDNS{infra: infra, hosts: make(map[string][]netip.Addr)}
	err = checkServicePlacements(ctx, db, serviceID, clientID, host, newBuildLookup(), answers)
	return answers, err
}

// CheckServiceUpdate checks the proposed owner against live placements and
// pool membership under the service lock.
func CheckServiceUpdate(ctx context.Context, tx *sql.Tx, serviceID, groupID, clientID int64, host string, answers *PlacementDNS) error {
	return checkServiceUpdate(ctx, tx, serviceID, groupID, clientID, host, newBuildLookup(), answers)
}

func checkServiceUpdate(ctx context.Context, db tunnelQuerier, serviceID, groupID, clientID int64, host string, lookup hostLookup, answers *PlacementDNS) error {
	owners, err := loadTunnelOwners(ctx, db, clientID,
		`n.node_group_id = COALESCE(NULLIF(?, 0), (SELECT node_group_id FROM services WHERE id = ?))`, groupID, serviceID)
	if err != nil {
		return err
	}
	if err := owners.screenService(ctx, lookup, clientID, host); err != nil {
		return err
	}

	return checkServicePlacements(ctx, db, serviceID, clientID, host, lookup, answers)
}

func checkServicePlacements(ctx context.Context, db tunnelQuerier, serviceID, clientID int64, host string, lookup hostLookup, answers *PlacementDNS) error {
	// Load copies and members separately to avoid multiplying the pool by
	// the fan-out. A stream pool has no fallback to the service backend.
	const inherited = `r.service_id = ? AND r.kind <> 'redirect' AND r.via_wg_peer_id IS NULL
		AND COALESCE(r.backend_ip_override, '') = ''`
	const query = `SELECT r.id, r.caddy_node_id, a.node_id, COALESCE(r.backend_resolve_node_side,0), NULL, 0
		FROM routes r LEFT JOIN route_node_assignments a ON a.route_id = r.id WHERE ` + inherited + `
		UNION ALL
		SELECT r.id, NULL, NULL, 0, u.host, u.port FROM routes r JOIN route_upstreams u ON u.route_id = r.id
		WHERE ` + inherited + ` AND COALESCE(r.upstream_external,0) = 0 AND u.enabled = 1
		UNION ALL
		SELECT 0, sr.caddy_node_id, NULL, 0, NULL, 0 FROM stream_routes sr
		WHERE sr.service_id = ? AND COALESCE(sr.backend_ip_override, '') = ''
		  AND NOT EXISTS (SELECT 1 FROM stream_upstreams u WHERE u.stream_route_id = sr.id)`
	rows, err := db.QueryContext(ctx, query, serviceID, serviceID, serviceID)
	if err != nil {
		return err
	}
	defer rows.Close()
	nodes := make(map[int64]map[int64]bool)
	pools := make(map[int64]placementTargets)
	for rows.Next() {
		var route int64
		var anchor, copyNode sql.NullInt64
		var name sql.NullString
		var nodeSide bool
		var port int
		if err := rows.Scan(&route, &anchor, &copyNode, &nodeSide, &name, &port); err != nil {
			return err
		}
		p := pools[route]
		p.client = clientID
		if name.Valid {
			p.pool = append(p.pool, caddyapi.Upstream{Host: name.String, Port: port})
		} else {
			p.nodeSide = nodeSide
		}
		pools[route] = p
		for _, node := range []sql.NullInt64{anchor, copyNode} {
			if node.Valid {
				if nodes[node.Int64] == nil {
					nodes[node.Int64] = make(map[int64]bool)
				}
				nodes[node.Int64][route] = true
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}

	// Only read-only checks may resolve names. A write must use preflight
	// answers with the live members, ports and owner on each copy.
	conn, canResolve := db.(*sql.DB)
	for node, routes := range nodes {
		local, err := nodeTunnelOwners(ctx, db, node)
		if err != nil {
			return err
		}
		failure := local.screenService(ctx, lookup, clientID, host)
		if failure == nil {
			continue
		}
		for route := range routes {
			p := pools[route]
			if len(p.pool) == 0 || (answers == nil && !canResolve) {
				return failure
			}
			if answers == nil {
				infra, err := streamguard.LoadInfraTargets(ctx, conn)
				if err != nil {
					return err
				}
				answers = &PlacementDNS{infra: infra, hosts: make(map[string][]netip.Addr)}
			}
			if canResolve {
				for _, u := range p.pool {
					name := strings.TrimSpace(u.Host)
					if name != "" && !tunnelAddr(name).IsValid() {
						answers.hosts[name], _ = lookup(ctx, name)
					}
				}
			}
			if !p.poolSurvives(ctx, local, answers) {
				return failure
			}
		}
	}
	return nil
}

func (owners *tunnelOwners) screenService(ctx context.Context, lookup hostLookup, clientID int64, host string) error {
	if !owners.active() {
		return nil
	}
	if a := tunnelAddr(host); a.IsValid() {
		host = a.String()
	}
	_, err := owners.streamTargets(streamguard.New(), clientID).PinHTTPBackendWithLookup(ctx, host, 0, lookup)
	return err
}

func ServiceBackendIsForeignTunnel(ctx context.Context, db *sql.DB, serviceID, clientID int64, backend string) (bool, error) {
	err := CheckServiceBackend(ctx, db, serviceID, 0, clientID, backend)
	if errors.Is(err, ErrForeignTunnel) {
		return true, nil
	}
	return false, err
}
