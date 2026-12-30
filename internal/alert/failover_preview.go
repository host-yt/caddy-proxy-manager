package alert

import (
	"context"
	"database/sql"
	"errors"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
)

func FailoverMovableRoutes(ctx context.Context, db *sql.DB, nodeID, groupID int64, ids []int64) (map[int64]bool, error) {
	plans := routes.ResolveFailoverPlacements(ctx, db, ids)
	reserved := routes.FailoverReservations{}
	out := make(map[int64]bool, len(ids))
	for _, id := range ids {
		plan := plans[id]
		if errors.Is(plan.Err, context.DeadlineExceeded) && ctx.Err() == nil {
			continue // The shared DNS budget expired before this route's turn.
		}
		if plan.Err != nil {
			return nil, plan.Err
		}
		ok, err := reserved.CanMove(ctx, db, id, nodeID, groupID, plan.Answers)
		if err != nil {
			return nil, err
		}
		out[id] = ok
	}
	return out, nil
}
