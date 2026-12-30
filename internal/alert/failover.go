package alert

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// tryAutoFailover moves active routes from a dead node to a healthy failover
// sibling, then resyncs the sibling. No-op when feature is disabled or wiring
// is missing.
func (e *Evaluator) tryAutoFailover(ctx context.Context, db *sql.DB, nodeID int64) {
	// DB setting takes precedence over env; allows runtime toggle without restart.
	if !store.AutoFailoverEnabled(ctx, db, e.Cfg.AutoFailoverEnabled) {
		return
	}
	if e.RouteSvc == nil {
		return
	}

	rows, err := db.QueryContext(ctx, `
		SELECT r.id, ng.id FROM routes r
		  JOIN caddy_nodes n ON n.id = r.caddy_node_id
		  JOIN node_groups ng ON ng.id = n.node_group_id
		 WHERE n.id = ? AND ng.mode = 'failover' AND r.status = 'active'
		 ORDER BY r.id`, nodeID)
	if err != nil {
		if e.Logger != nil {
			e.Logger.Warn("auto_failover: route query failed", "node_id", nodeID, "err", err)
		}
		return
	}
	defer rows.Close()

	var groupID int64
	var routeIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id, &groupID); err != nil {
			return
		}
		routeIDs = append(routeIDs, id)
	}
	_ = rows.Close()

	if rows.Err() != nil || len(routeIDs) == 0 {
		return
	}

	// Move each route and write an audit trail.
	moved := map[int64]bool{}
	plans := routes.ResolveFailoverPlacements(ctx, db, routeIDs)
	for _, rid := range routeIDs {
		siblingID, err := e.RouteSvc.FailoverActiveRoute(ctx, rid, nodeID, groupID, plans[rid])
		if err != nil {
			if e.Logger != nil {
				e.Logger.Warn("auto_failover: route update failed", "route_id", rid, "err", err)
			}
			continue
		}
		moved[siblingID] = true
		audit.Write(ctx, db, e.Logger, nil, audit.Entry{
			ActorType: audit.ActorSystem,
			Action:    "node.failover.route_moved",
			Entity:    "route",
			EntityID:  fmt.Sprintf("%d", rid),
			Meta: map[string]any{
				"from_node": nodeID,
				"to_node":   siblingID,
			},
		})
	}

	for dest := range moved {
		if err := e.RouteSvc.Resync(ctx, dest); err != nil && e.Logger != nil {
			e.Logger.Warn("auto_failover: resync failed", "sibling_id", dest, "err", err)
		}
	}
}

// failoverRoutesSQL selects the dead node's (first placeholder) active routes
// whose peers the sibling (the next three placeholders) can serve. Each peer
// column passes when the route references no peer through it, or the sibling
// holds an eligible member of it.
const failoverRoutesSQL = `SELECT r.id FROM routes r
		  WHERE r.caddy_node_id = ? AND r.status = 'active'
		    AND (r.via_wg_peer_id IS NULL OR EXISTS (
	         SELECT 1 FROM services sv
	           JOIN customer_wg_peer pb ON pb.id = r.via_wg_peer_id AND (pb.client_id = sv.client_id OR sv.client_id IN (` + routes.OperatorClientsSQL + `))
	           JOIN customer_wg_peer pu ON pu.node_id = ? AND pu.status <> 'revoked'
	                AND pu.client_id = pb.client_id
	                AND (pu.id = pb.id OR pu.peer_group_id = pb.peer_group_id)
	           JOIN caddy_nodes dn ON dn.id = pu.node_id AND dn.tunnel_enabled = 1
	          WHERE sv.id = r.service_id))
		    AND (COALESCE(r.sso_provider_url, '') = '' OR (r.sso_via_wg_peer_id IS NULL OR EXISTS (
	         SELECT 1 FROM services sv
	           JOIN customer_wg_peer pb ON pb.id = r.sso_via_wg_peer_id AND (pb.client_id = sv.client_id OR sv.client_id IN (` + routes.OperatorClientsSQL + `))
	           JOIN customer_wg_peer pu ON pu.node_id = ? AND pu.status <> 'revoked'
	                AND pu.client_id = pb.client_id
	                AND (pu.id = pb.id OR pu.peer_group_id = pb.peer_group_id)
	           JOIN caddy_nodes dn ON dn.id = pu.node_id AND dn.tunnel_enabled = 1
	          WHERE sv.id = r.service_id)))
		    AND (COALESCE(r.dns_resolver_ip, '') <> ''
		         OR (COALESCE(r.backend_resolve_node_side, 0) = 0 AND COALESCE(r.upstream_external, 0) = 0)
		         OR (COALESCE(r.upstream_external, 0) = 0 AND r.kind <> 'redirect'
		             AND EXISTS (SELECT 1 FROM route_upstreams u WHERE u.route_id = r.id AND u.enabled = 1))
		         OR (r.dns_resolver_via_wg_peer_id IS NULL OR EXISTS (
	         SELECT 1 FROM services sv
	           JOIN customer_wg_peer pb ON pb.id = r.dns_resolver_via_wg_peer_id AND (pb.client_id = sv.client_id OR sv.client_id IN (` + routes.OperatorClientsSQL + `))
	           JOIN customer_wg_peer pu ON pu.node_id = ? AND pu.status <> 'revoked'
	                AND pu.client_id = pb.client_id
	                AND (pu.id = pb.id OR pu.peer_group_id = pb.peer_group_id)
	           JOIN caddy_nodes dn ON dn.id = pu.node_id AND dn.tunnel_enabled = 1
	          WHERE sv.id = r.service_id)))`
