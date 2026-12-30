package routes

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// PlacementDNS is populated before taking a write transaction. A failed
// lookup is not an ownership verdict. Emission still screens the actual dial.
type PlacementDNS map[string][]netip.Addr

func (answers PlacementDNS) resolve(ctx context.Context, host string) {
	host = strings.TrimSpace(host)
	if _, ok := answers[host]; ok || host == "" || tunnelAddr(host).IsValid() {
		return
	}
	answers[host], _ = lookupTunnelHost(ctx, host)
}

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
	rows, err := db.QueryContext(ctx, `SELECT host, 1 FROM route_upstreams WHERE route_id = ? AND enabled = 1
		 UNION ALL SELECT upstream_host, 0 FROM route_location_rules WHERE route_id = ?
		     AND COALESCE(action,'') IN ('','proxy') AND upstream_host IS NOT NULL`, id, id)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var host string
		var pool bool
		if err := rows.Scan(&host, &pool); err != nil {
			return p, err
		}
		if pool {
			if p.external {
				continue
			}
			// A dynamic resolver takes precedence over a pool.
			if !p.nodeSide || tunnelAddr(p.primary).IsValid() || (p.resolver == "" && p.dnsPeer == 0 && p.peer == 0) {
				p.primary = ""
			}
		}
		p.children = append(p.children, host)
	}
	return p, rows.Err()
}

func ResolveRoutePlacement(ctx context.Context, db *sql.DB, routeID int64, clone bool) (PlacementDNS, error) {
	p, err := readPlacement(ctx, db, routeID, clone)
	if err != nil {
		return nil, err
	}
	answers := PlacementDNS{}
	if p.peer == 0 || p.nodeSide || p.external {
		answers.resolve(ctx, p.primary)
	}
	if p.ssoPeer == 0 {
		answers.resolve(ctx, p.sso)
	}
	for _, host := range p.children {
		answers.resolve(ctx, host)
	}
	return answers, ctx.Err()
}

// CheckRoutePlacement re-reads live targets under the route lock. A new
// hostname since preflight needs a retry, never a DNS lookup under that lock.
// A nil answer set is for the read-only, literal-only doctor inventory.
func CheckRoutePlacement(ctx context.Context, db placementQueries, routeID, nodeID int64, allowBound bool, answers PlacementDNS) error {
	p, err := readPlacement(ctx, db, routeID, false)
	if err != nil {
		return err
	}
	owners, err := nodeTunnelOwners(ctx, db, nodeID)
	if err != nil {
		return err
	}
	check := func(host string) error {
		host = strings.TrimSpace(host)
		if a := tunnelAddr(host); a.IsValid() {
			return owners.checkAddrs(p.client, []netip.Addr{a})
		}
		if host == "" || !owners.active() || answers == nil {
			return nil
		}
		addrs, ok := answers[host]
		if !ok {
			return errors.New("route destination changed during placement, retry")
		}
		return owners.checkAddrs(p.client, addrs)
	}
	member := func(id int64) (string, error) {
		return checkTunnelPlacement(ctx, db, p.client, id, []int64{nodeID})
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
		} else if p.primary != "" && !tunnelAddr(p.primary).IsValid() {
			if err := check(p.resolver); err != nil {
				return err
			}
		}
	}
	return check(p.primary)
}
