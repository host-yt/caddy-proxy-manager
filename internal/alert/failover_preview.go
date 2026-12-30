package alert

import (
	"context"
	"database/sql"
	"errors"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
)

// FailoverMovableRoutes returns the ids of nodeID's routes that auto-failover
// would move to siblingID. It runs failoverRoutesSQL, the exact query
// tryAutoFailover uses, so the admin preview cannot drift from the real move.
func FailoverMovableRoutes(ctx context.Context, db *sql.DB, nodeID, siblingID int64) (map[int64]bool, error) {
	rows, err := db.QueryContext(ctx, failoverRoutesSQL, nodeID, siblingID, siblingID, siblingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make(map[int64]bool, len(ids))
	for id, plan := range routes.ResolveFailoverPlacements(ctx, db, ids) {
		if errors.Is(plan.Err, context.DeadlineExceeded) && ctx.Err() == nil {
			continue // The shared DNS budget expired before this route's turn.
		}
		if plan.Err != nil {
			return nil, plan.Err
		}
		err = routes.CheckRoutePlacement(ctx, db, id, siblingID, true, plan.Answers)
		if errors.Is(err, routes.ErrForeignTunnel) || errors.Is(err, routes.ErrTunnelNotOnNode) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, nil
}
