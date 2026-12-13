package alert

import (
	"context"
	"database/sql"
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
	return out, rows.Err()
}
