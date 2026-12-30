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
