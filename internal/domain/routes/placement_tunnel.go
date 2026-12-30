package routes

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
	"github.com/host-yt/caddy-proxy-manager/internal/wireguard"
)

// PlacementDNS captures DNS answers and the infrastructure deny set needed
// to screen pool members before taking a write transaction.
type PlacementDNS struct {
	hosts    map[string][]netip.Addr
	infra    *streamguard.InfraTargets
	fallback *placementTargets // pending only until pool DNS completes
}

type placementTargets struct {
	client, peer, ssoPeer, dnsPeer int64
	primary, sso, resolver         string
	pool                           []caddyapi.Upstream
	locations                      []string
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
	// Location rules inherit the database collation, which can differ from
	// the pool's. Keep the two host columns separate across the UNION.
	rows, err := db.QueryContext(ctx, `SELECT host, port, NULL FROM route_upstreams WHERE route_id = ? AND enabled = 1
		 UNION ALL SELECT NULL, 0, upstream_host FROM route_location_rules WHERE route_id = ?
		     AND COALESCE(action,'') IN ('','proxy') AND upstream_host IS NOT NULL`, id, id)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var pool, location sql.NullString
		var port int
		if err := rows.Scan(&pool, &port, &location); err != nil {
			return p, err
		}
		if pool.Valid {
			if p.external {
				continue
			}
			p.pool = append(p.pool, caddyapi.Upstream{Host: pool.String, Port: port})
		} else {
			p.locations = append(p.locations, location.String)
		}
	}
	return p, rows.Err()
}

func (p placementTargets) preflight(loadInfra func() (*streamguard.InfraTargets, error)) (*PlacementDNS, error) {
	answers := &PlacementDNS{hosts: make(map[string][]netip.Addr)}
	if len(p.pool) > 0 {
		infra, err := loadInfra()
		if err != nil {
			return nil, err
		}
		answers.infra = infra
	}
	add := func(host string) {
		host = strings.TrimSpace(host)
		if host != "" && !tunnelAddr(host).IsValid() {
			answers.hosts[host] = nil
		}
	}
	if p.peer == 0 || p.external {
		p.primary = strings.TrimSpace(p.primary)
		if len(p.pool) == 0 {
			add(p.primary)
		} else if p.primary != "" && !tunnelAddr(p.primary).IsValid() {
			answers.fallback = &p
		}
	}
	if p.ssoPeer == 0 {
		add(p.sso)
	}
	for _, u := range p.pool {
		add(u.Host)
	}
	for _, host := range p.locations {
		add(host)
	}
	return answers, nil
}

func (answers *PlacementDNS) fallbackHost(ctx context.Context) string {
	p := answers.fallback
	answers.fallback = nil
	if p == nil {
		return ""
	}
	if _, resolved := answers.hosts[p.primary]; resolved {
		return ""
	}
	if p.poolSurvives(ctx, nil, answers) {
		return ""
	}
	return p.primary
}

func ResolveRoutePlacement(ctx context.Context, db *sql.DB, routeID int64, clone bool) (*PlacementDNS, error) {
	p, err := readPlacement(ctx, db, routeID, clone)
	if err != nil {
		return nil, err
	}
	answers, err := p.preflight(func() (*streamguard.InfraTargets, error) {
		return streamguard.LoadInfraTargets(ctx, db)
	})
	if err != nil {
		return nil, err
	}
	for host := range answers.hosts {
		answers.hosts[host], _ = lookupTunnelHost(ctx, host)
	}
	if host := answers.fallbackHost(ctx); host != "" {
		answers.hosts[host], _ = lookupTunnelHost(ctx, host)
	}
	return answers, ctx.Err()
}

// FailoverPlacement keeps read errors and the set of preflighted names local
// to each route, even when several routes share a DNS answer.
type FailoverPlacement struct {
	Answers *PlacementDNS
	Err     error
}

// ResolveFailoverPlacements finishes DNS before any move takes a write lock.
func ResolveFailoverPlacements(ctx context.Context, db *sql.DB, ids []int64) map[int64]FailoverPlacement {
	plans := make(map[int64]FailoverPlacement, len(ids))
	loadInfra := sync.OnceValues(func() (*streamguard.InfraTargets, error) {
		return streamguard.LoadInfraTargets(ctx, db)
	})
	for _, id := range ids {
		p, err := readPlacement(ctx, db, id, false)
		if err != nil {
			plans[id] = FailoverPlacement{Err: err}
			continue
		}
		answers, err := p.preflight(loadInfra)
		plans[id] = FailoverPlacement{Answers: answers, Err: err}
	}
	resolveFailoverDNS(ctx, plans)
	return plans
}

func resolveFailoverDNS(ctx context.Context, plans map[int64]FailoverPlacement) {
	// Budget only DNS. Moves and the final push use the caller's context.
	dnsCtx, cancel := context.WithTimeout(ctx, buildDNSBudget)
	defer cancel()
	type result struct {
		host     string
		addrs    []netip.Addr
		complete bool
	}
	// Only the dispatcher updates plans. Each pool waits for its own names,
	// independently of other routes, location rules and SSO lookups.
	var pending []string
	waiting := make(map[string][]func([]netip.Addr))
	for _, plan := range plans {
		if plan.Err != nil {
			continue
		}
		for host := range plan.Answers.hosts {
			pending = append(pending, host)
		}
	}
	for _, plan := range plans {
		if plan.Err != nil || plan.Answers.fallback == nil {
			continue
		}
		answers := plan.Answers
		fallback := func() {
			if host := answers.fallbackHost(ctx); host != "" {
				answers.hosts[host] = nil
				pending = append(pending, host) // next free worker
			}
		}
		remaining := 0
		for _, u := range answers.fallback.pool {
			host := strings.TrimSpace(u.Host)
			if _, needsDNS := answers.hosts[host]; !needsDNS {
				continue
			}
			remaining++
			key := strings.ToLower(host)
			waiting[key] = append(waiting[key], func(addrs []netip.Addr) {
				answers.hosts[host] = addrs
				remaining--
				if remaining == 0 {
					fallback()
				}
			})
		}
		if remaining == 0 {
			fallback()
		}
	}

	shared := make(map[string]*result)
	done := make(chan *result)
	for active := 0; active > 0 || len(pending) > 0; {
		if active < buildDNSWorkers && len(pending) > 0 {
			last := len(pending) - 1
			host := pending[last]
			pending = pending[:last]
			key := strings.ToLower(host)
			if shared[key] != nil || dnsCtx.Err() != nil {
				continue
			}
			answer := &result{host: host}
			shared[key] = answer
			active++
			go func() {
				answer.addrs, _ = lookupTunnelHost(dnsCtx, host)
				answer.complete = dnsCtx.Err() == nil || len(answer.addrs) > 0
				done <- answer
			}()
			continue
		}
		answer := <-done
		active--
		if answer.complete {
			for _, notify := range waiting[strings.ToLower(answer.host)] {
				notify(answer.addrs)
			}
		}
	}

	// A completed miss can be a node-only name. A lookup cut short or
	// never started must wait for another failover pass.
	for id, plan := range plans {
		if plan.Err != nil {
			continue
		}
		for host := range plan.Answers.hosts {
			answer := shared[strings.ToLower(host)]
			if answer == nil || !answer.complete {
				plans[id] = FailoverPlacement{Err: dnsCtx.Err()}
				break
			}
			plan.Answers.hosts[host] = answer.addrs
		}
	}
}

// Retained allocations still establish ownership, but only peers the agent
// can install on this node can serve a direct dial to their assigned IP.
func usableTunnelAddrs(ctx context.Context, db tunnelQuerier, nodeID, clientID int64) (map[netip.Addr]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT assigned_ip, pubkey FROM customer_wg_peer
		WHERE node_id = ? AND (client_id = ? OR ? IN (`+OperatorClientsSQL+`))
		  AND status IN ('active','pending') AND pubkey IS NOT NULL`, nodeID, clientID, clientID)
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

// Only a surviving member replaces the primary and its resolver. Use the live
// hosts and ports with the preflight answers, without DNS or cache writes.
func (p placementTargets) poolSurvives(ctx context.Context, owners *tunnelOwners, answers *PlacementDNS) bool {
	if len(p.pool) == 0 {
		return false
	}
	if answers == nil {
		// The doctor checks stored literals only.
		answers = &PlacementDNS{infra: streamguard.New()}
	}
	if answers.infra == nil {
		return false // a pool appeared since preflight
	}
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		return answers.hosts[host], nil
	}
	pin := func(host string, port int) (pinEntry, error) {
		if err := screenEmitted(answers.infra, host, port); err != nil {
			return pinEntry{}, err
		}
		return pinEntry{addrs: answers.hosts[host]}.screen(ctx, answers.infra, host, port)
	}
	// Before a destination is chosen, require answers to pass the stricter
	// pinning screen. A completed miss still has the node-side waiver. Each
	// candidate checks ownership of every member separately.
	r := caddyapi.Route{ResolveNodeSide: p.nodeSide && owners != nil}
	screen := screenerFor(ctx, answers.infra, r, pin, lookup, owners, p.client)
	for _, u := range p.pool {
		host := strings.TrimSpace(u.Host)
		if _, ok := answers.hosts[host]; !ok && answers.hosts != nil && !tunnelAddr(host).IsValid() {
			continue // a new name has not been screened, even with a waiver
		}
		_, _, err := screen(host, u.Port, modeScreen)
		if err == nil || (owners == nil && p.nodeSide && errors.Is(err, streamguard.ErrUnresolved)) {
			return true
		}
	}
	return false
}

// CheckRoutePlacement re-reads live targets under the route lock. A new
// hostname since preflight needs a retry, never a DNS lookup under that lock.
// A nil answer set is for the read-only, literal-only doctor inventory.
func CheckRoutePlacement(ctx context.Context, db placementQueries, routeID, nodeID int64, allowBound bool, answers *PlacementDNS) error {
	return checkRoutePlacement(ctx, db, routeID, nodeID, allowBound, answers, existingBinding)
}

func checkRoutePlacement(ctx context.Context, db placementQueries, routeID, nodeID int64, allowBound bool, answers *PlacementDNS, mode bindingMode) error {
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
		addrs, ok := answers.hosts[host]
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
	for _, u := range p.pool {
		if err := check(u.Host); err != nil {
			return err
		}
	}
	for _, host := range p.locations {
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
		if !p.external && (SamePeerAddress(p.primary, base) || tunnelBackendDial(false, p.nodeSide, p.primary, base) != p.primary) {
			p.primary = ""
		}
	}
	if p.poolSurvives(ctx, owners, answers) {
		return nil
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
	if p.peer != 0 && p.nodeSide && !p.external && !tunnelAddr(p.primary).IsValid() {
		return nil // the container name belongs to the peer's DNS namespace
	}
	return check(p.primary)
}
