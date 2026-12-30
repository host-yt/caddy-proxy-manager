package routes

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/wireguard"
)

// PlacementDNS is populated before taking a write transaction. A failed
// lookup is not an ownership verdict. Emission still screens the actual dial.
type PlacementDNS map[string][]netip.Addr

type placementTargets struct {
	client, peer, ssoPeer, dnsPeer int64
	primary, sso, resolver         string
	children                       []string
	nodeSide, external             bool
}

// A clone copies only the route row. Its previously shadowed primary is live.
func readPlacement(ctx context.Context, db placementQueries, id int64, clone bool) (placementTargets, error) {
	var p placementTargets
	var kind, provider string
	lock := ""
	if _, ok := db.(*sql.Tx); ok {
		lock = store.ForUpdate()
	}
	err := db.QueryRowContext(ctx, `SELECT COALESCE(s.client_id,0), COALESCE(r.kind,''),
	        COALESCE(r.via_wg_peer_id,0), COALESCE(r.upstream_external,0), COALESCE(r.backend_resolve_node_side,0),
	        COALESCE(NULLIF(r.backend_ip_override,''), CASE WHEN r.via_wg_peer_id IS NULL THEN s.backend_ip END,''),
	        COALESCE(r.sso_provider_url,''), COALESCE(r.sso_via_wg_peer_id,0),
	        COALESCE(r.dns_resolver_ip,''), COALESCE(r.dns_resolver_via_wg_peer_id,0)
	   FROM routes r LEFT JOIN services s ON s.id = r.service_id WHERE r.id = ?`+lock, id).
		Scan(&p.client, &kind, &p.peer, &p.external, &p.nodeSide, &p.primary,
			&provider, &p.ssoPeer, &p.resolver, &p.dnsPeer)
	if err != nil {
		return p, err
	}
	p.sso, _, _ = caddyapi.SSODialTarget(caddyapi.Route{SSOProviderURL: provider})
	if kind == "redirect" {
		p.primary, p.peer = "", 0
		return p, nil
	}
	if clone {
		return p, nil
	}
	// Match the renderer before collecting names for DNS preflight. An
	// empty primary on a bound route stands for the local peer's IP.
	dynamic := p.nodeSide && p.primary != "" && net.ParseIP(p.primary) == nil &&
		(p.resolver != "" || p.dnsPeer != 0)
	// Location rules inherit the database collation, which can differ from
	// the pool's. Keep the two host columns separate across the UNION.
	rows, err := db.QueryContext(ctx, `SELECT host, NULL FROM route_upstreams WHERE route_id = ? AND enabled = 1
		 UNION ALL SELECT NULL, upstream_host FROM route_location_rules WHERE route_id = ?
		     AND COALESCE(action,'') IN ('','proxy') AND upstream_host IS NOT NULL`, id, id)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var pool, location sql.NullString
		if err := rows.Scan(&pool, &location); err != nil {
			return p, err
		}
		if pool.Valid {
			if p.external || dynamic {
				continue
			}
			p.primary = ""
			p.children = append(p.children, pool.String)
		} else {
			p.children = append(p.children, location.String)
		}
	}
	return p, rows.Err()
}

func (p placementTargets) names() PlacementDNS {
	answers := PlacementDNS{}
	add := func(host string) {
		host = strings.TrimSpace(host)
		if host != "" && !tunnelAddr(host).IsValid() {
			answers[host] = nil
		}
	}
	if p.peer == 0 || p.nodeSide || p.external {
		add(p.primary)
	}
	if p.ssoPeer == 0 {
		add(p.sso)
	}
	for _, host := range p.children {
		add(host)
	}
	return answers
}

func ResolveRoutePlacement(ctx context.Context, db *sql.DB, routeID int64, clone bool) (PlacementDNS, error) {
	p, err := readPlacement(ctx, db, routeID, clone)
	if err != nil {
		return nil, err
	}
	answers := p.names()
	for host := range answers {
		answers[host], _ = lookupTunnelHost(ctx, host)
	}
	return answers, ctx.Err()
}

// FailoverPlacement keeps read errors and the set of preflighted names local
// to each route, even when several routes share a DNS answer.
type FailoverPlacement struct {
	Answers PlacementDNS
	Err     error
}

// ResolveFailoverPlacements finishes DNS before any move takes a write lock.
func ResolveFailoverPlacements(ctx context.Context, db *sql.DB, ids []int64) map[int64]FailoverPlacement {
	plans := make(map[int64]FailoverPlacement, len(ids))
	for _, id := range ids {
		p, err := readPlacement(ctx, db, id, false)
		plans[id] = FailoverPlacement{Answers: p.names(), Err: err}
	}
	resolveFailoverDNS(ctx, plans)
	return plans
}

func resolveFailoverDNS(ctx context.Context, plans map[int64]FailoverPlacement) {
	// Budget only DNS. Moves and the final push use the caller's context.
	dnsCtx, cancel := context.WithTimeout(ctx, buildDNSBudget)
	defer cancel()
	var workers errgroup.Group
	workers.SetLimit(buildDNSWorkers)
	type result struct {
		addrs    []netip.Addr
		complete bool
	}
	shared := make(map[string]*result)
	for _, plan := range plans {
		if plan.Err != nil {
			continue
		}
		for host := range plan.Answers {
			key := strings.ToLower(host)
			if shared[key] != nil || dnsCtx.Err() != nil {
				continue
			}
			answer := &result{}
			shared[key] = answer
			workers.Go(func() error {
				if dnsCtx.Err() == nil {
					answer.addrs, _ = lookupTunnelHost(dnsCtx, host)
					answer.complete = dnsCtx.Err() == nil || len(answer.addrs) > 0
				}
				return nil
			})
		}
	}
	_ = workers.Wait()
	for id, plan := range plans {
		if plan.Err != nil {
			continue
		}
		for host := range plan.Answers {
			answer := shared[strings.ToLower(host)]
			// A completed miss can be a node-only name. A lookup cut
			// short or never started must wait for another failover pass.
			if answer == nil || !answer.complete {
				plans[id] = FailoverPlacement{Err: dnsCtx.Err()}
				break
			}
			plan.Answers[host] = answer.addrs
		}
	}
}

// Retained allocations still establish ownership, but only peers the agent
// can install on this node can serve a direct dial to their assigned IP.
func usableTunnelAddrs(ctx context.Context, db tunnelQuerier, nodeID, clientID int64) (map[netip.Addr]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT assigned_ip, pubkey FROM customer_wg_peer
		WHERE node_id = ? AND client_id = ? AND status IN ('active','pending') AND pubkey IS NOT NULL`, nodeID, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	usable := make(map[netip.Addr]bool)
	for rows.Next() {
		var ip, pubkey string
		if err := rows.Scan(&ip, &pubkey); err != nil {
			return nil, err
		}
		// WireGuard public keys and preshared keys share the same wire format.
		if a, err := netip.ParseAddr(ip); err == nil && a.Zone() == "" && wireguard.ValidPresharedKey(pubkey) {
			usable[a.Unmap()] = true
		}
	}
	return usable, rows.Err()
}

// CheckRoutePlacement re-reads live targets under the route lock. A new
// hostname since preflight needs a retry, never a DNS lookup under that lock.
// A nil answer set is for the read-only, literal-only doctor inventory.
func CheckRoutePlacement(ctx context.Context, db placementQueries, routeID, nodeID int64, allowBound bool, answers PlacementDNS) error {
	return checkRoutePlacement(ctx, db, routeID, nodeID, allowBound, answers, existingBinding)
}

func checkRoutePlacement(ctx context.Context, db placementQueries, routeID, nodeID int64, allowBound bool, answers PlacementDNS, mode bindingMode) error {
	p, err := readPlacement(ctx, db, routeID, false)
	if err != nil {
		return err
	}
	owners, err := nodeTunnelOwners(ctx, db, nodeID)
	if err != nil {
		return err
	}
	var usable map[netip.Addr]bool
	checkAddrs := func(addrs []netip.Addr) error {
		if err := owners.checkAddrs(p.client, addrs); err != nil {
			return err
		}
		for _, addr := range addrs {
			a := addr.WithZone("").Unmap()
			if _, allocated := owners.peers[a]; !allocated {
				continue
			}
			if !owners.enabled {
				return ErrTunnelNotOnNode
			}
			if usable == nil {
				local, err := usableTunnelAddrs(ctx, db, nodeID, p.client)
				if err != nil {
					return err
				}
				usable = local
			}
			if !usable[a] {
				return ErrTunnelNotOnNode
			}
		}
		return nil
	}
	check := func(host string) error {
		host = strings.TrimSpace(host)
		if a := tunnelAddr(host); a.IsValid() {
			return checkAddrs([]netip.Addr{a})
		}
		if host == "" || !owners.active() || answers == nil {
			return nil
		}
		addrs, ok := answers[host]
		if !ok {
			return errors.New("route destination changed during placement, retry")
		}
		return checkAddrs(addrs)
	}
	member := func(id int64) (string, error) {
		// The agent removes all peers while the node tunnel is disabled.
		if !owners.enabled {
			return "", ErrTunnelNotOnNode
		}
		return checkTunnelPlacement(ctx, db, p.client, id, []int64{nodeID}, mode)
	}
	if p.sso != "" {
		if p.ssoPeer != 0 {
			if _, err := member(p.ssoPeer); err != nil {
				return err
			}
		} else if err := check(p.sso); err != nil {
			return err
		}
	}
	for _, host := range p.children {
		if err := check(host); err != nil {
			return err
		}
	}
	if p.peer != 0 {
		if !allowBound {
			return ErrTunnelNotOnNode
		}
		base, err := member(p.peer)
		if err != nil {
			return err
		}
		if !p.external && (sameTunnelAddr(p.primary, base) || tunnelBackendDial(false, p.nodeSide, p.primary, base) != p.primary) {
			p.primary = ""
		}
	}
	if p.nodeSide || p.external {
		if p.resolver == "" && p.dnsPeer != 0 {
			if _, err := member(p.dnsPeer); err != nil {
				return err
			}
		} else if p.primary != "" && net.ParseIP(p.primary) == nil {
			if err := check(p.resolver); err != nil {
				return err
			}
		}
	}
	return check(p.primary)
}
