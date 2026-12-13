package store

import (
	"context"
	"database/sql"
	"fmt"
)

// AllocateRouteID returns NULL for MariaDB's AUTO_INCREMENT, or reserves an
// explicit SQLite ID in the same transaction that will insert the route.
// SQLite's ordinary INTEGER PRIMARY KEY can reuse a deleted ID, while WAF
// events intentionally retain it after deletion.
func AllocateRouteID(ctx context.Context, tx *sql.Tx) (sql.NullInt64, error) {
	if Driver() != "sqlite3" {
		return sql.NullInt64{}, nil
	}
	var id int64
	err := tx.QueryRowContext(ctx, `UPDATE route_id_sequence
		SET last_id = MAX(last_id, COALESCE((SELECT MAX(id) FROM routes), 0)) + 1
		WHERE singleton = 1
		RETURNING last_id`).Scan(&id)
	if err != nil {
		return sql.NullInt64{}, fmt.Errorf("allocate SQLite route ID: %w", err)
	}
	return sql.NullInt64{Int64: id, Valid: true}, nil
}
