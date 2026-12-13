package store

import (
	"context"
	"database/sql"
	"errors"
)

// AutoFailoverEnabled resolves the operator's saved setting before the
// startup default. A failed read must not bypass a saved disable setting.
func AutoFailoverEnabled(ctx context.Context, db *sql.DB, startupDefault bool) (bool, error) {
	var value string
	err := db.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key` = ?", "failover.auto_enabled").Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return startupDefault, nil
	}
	return err == nil && value == "1", err
}
