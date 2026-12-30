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
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for id := range out {
		answers, err := routes.ResolveRoutePlacement(ctx, db, id, false)
		if err != nil {
			return nil, err
		}
		err = routes.CheckRoutePlacement(ctx, db, id, siblingID, true, answers)
		if errors.Is(err, routes.ErrForeignTunnel) || errors.Is(err, routes.ErrTunnelNotOnNode) {
			delete(out, id)
		} else if err != nil {
			return nil, err
		}
	}
	return out, nil
}
