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

	// Find a healthy enabled sibling in the same failover node_group.
	var siblingID int64
	err := db.QueryRowContext(ctx, `
		SELECT n2.id
		  FROM caddy_nodes n1
		  JOIN caddy_nodes n2
		    ON n2.node_group_id = n1.node_group_id AND n2.id <> n1.id
		  JOIN node_groups ng ON ng.id = n1.node_group_id
		 WHERE n1.id = ?
		   AND n2.health_status = 'healthy'
		   AND `+store.NodeLive("n2")+`
		   AND ng.mode = 'failover'
		 LIMIT 1`, nodeID).Scan(&siblingID)
	if err == sql.ErrNoRows {
		if e.Logger != nil {
			e.Logger.Warn("auto_failover: no healthy sibling", "node_id", nodeID)
		}
		return
	}
	if err != nil {
		if e.Logger != nil {
			e.Logger.Warn("auto_failover: sibling query failed", "node_id", nodeID, "err", err)
		}
		return
	}

	// Collect active routes on the dead node. A route moves only when the
	// sibling can serve every tunnel it depends on: the backend peer, an SSO
	// peer for a configured provider, and a DNS resolver peer where the node
	// resolves the backend name and no explicit resolver IP overrides it, each as the same client's peer (the
	// bound one or its HA group member) on a node whose tunnel is enabled.
	// The build would skip or bypass it there, and moving it would strand it
	// on the sibling after the dead node recovers.
	rows, err := db.QueryContext(ctx,
		failoverRoutesSQL,
		nodeID, siblingID, siblingID, siblingID)
	if err != nil {
		if e.Logger != nil {
			e.Logger.Warn("auto_failover: route query failed", "node_id", nodeID, "err", err)
		}
		return
	}
	defer rows.Close()

	var routeIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			routeIDs = append(routeIDs, id)
		}
	}
	_ = rows.Close()

	if len(routeIDs) == 0 {
		return
	}

	// Move each route and write an audit trail.
	plans := routes.ResolveFailoverPlacements(ctx, db, routeIDs)
	for _, rid := range routeIDs {
		if err := moveFailoverRoute(ctx, db, rid, nodeID, siblingID, plans[rid]); err != nil {
			if e.Logger != nil {
				e.Logger.Warn("auto_failover: route update failed", "route_id", rid, "err", err)
			}
			continue
		}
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

	// Rebuild Caddy config on the sibling to pick up the new routes.
	if err := e.RouteSvc.Resync(ctx, siblingID); err != nil && e.Logger != nil {
		e.Logger.Warn("auto_failover: resync failed", "sibling_id", siblingID, "err", err)
	}
}

func moveFailoverRoute(ctx context.Context, db *sql.DB, rid, src, dest int64, plan routes.FailoverPlacement) error {
	if plan.Err != nil {
		return plan.Err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := routes.CheckRoutePlacement(ctx, tx, rid, dest, true, plan.Answers); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE routes SET caddy_node_id = ? WHERE id = ? AND caddy_node_id = ? AND status = 'active'`, dest, rid, src)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("route %d changed during failover", rid)
	}
	return tx.Commit()
}

// failoverRoutesSQL selects the dead node's (first placeholder) active routes
// whose peers the sibling (the next three placeholders) can serve. Each peer
// column passes when the route references no peer through it, or the sibling
// holds an eligible member of it.
const failoverRoutesSQL = `SELECT r.id FROM routes r
		  WHERE r.caddy_node_id = ? AND r.status = 'active'
		    AND (r.via_wg_peer_id IS NULL OR EXISTS (
	         SELECT 1 FROM services sv
	           JOIN customer_wg_peer pb ON pb.id = r.via_wg_peer_id AND pb.client_id = sv.client_id
	           JOIN customer_wg_peer pu ON pu.node_id = ? AND pu.status <> 'revoked'
	                AND pu.client_id = pb.client_id
	                AND (pu.id = pb.id OR pu.peer_group_id = pb.peer_group_id)
	           JOIN caddy_nodes dn ON dn.id = pu.node_id AND dn.tunnel_enabled = 1
	          WHERE sv.id = r.service_id))
		    AND (COALESCE(r.sso_provider_url, '') = '' OR (r.sso_via_wg_peer_id IS NULL OR EXISTS (
	         SELECT 1 FROM services sv
	           JOIN customer_wg_peer pb ON pb.id = r.sso_via_wg_peer_id AND pb.client_id = sv.client_id
	           JOIN customer_wg_peer pu ON pu.node_id = ? AND pu.status <> 'revoked'
	                AND pu.client_id = pb.client_id
	                AND (pu.id = pb.id OR pu.peer_group_id = pb.peer_group_id)
	           JOIN caddy_nodes dn ON dn.id = pu.node_id AND dn.tunnel_enabled = 1
	          WHERE sv.id = r.service_id)))
		    AND (COALESCE(r.dns_resolver_ip, '') <> ''
		         OR (COALESCE(r.backend_resolve_node_side, 0) = 0 AND COALESCE(r.upstream_external, 0) = 0)
		         OR (r.dns_resolver_via_wg_peer_id IS NULL OR EXISTS (
	         SELECT 1 FROM services sv
	           JOIN customer_wg_peer pb ON pb.id = r.dns_resolver_via_wg_peer_id AND pb.client_id = sv.client_id
	           JOIN customer_wg_peer pu ON pu.node_id = ? AND pu.status <> 'revoked'
	                AND pu.client_id = pb.client_id
	                AND (pu.id = pb.id OR pu.peer_group_id = pb.peer_group_id)
	           JOIN caddy_nodes dn ON dn.id = pu.node_id AND dn.tunnel_enabled = 1
	          WHERE sv.id = r.service_id)))`
