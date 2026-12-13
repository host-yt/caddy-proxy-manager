package store

import (
	"context"
	"database/sql"
)

// NodeLive is the SQL predicate for a caddy_nodes row that may receive config
// pushes and health probes: enabled and approved. alias is the table alias
// ("n") or "" for an unaliased query.
func NodeLive(alias string) string {
	if alias != "" {
		alias += "."
	}
	return alias + "is_enabled = 1 AND " + alias + "approved_at IS NOT NULL"
}

// AutoFailoverEnabled is the automatic-failover switch every route mover
// obeys: the saved failover.auto_enabled setting, or envDefault
// (ENABLE_AUTO_FAILOVER) until the setting is first saved.
func AutoFailoverEnabled(ctx context.Context, db *sql.DB, envDefault bool) bool {
	var v string
	if db.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key`=?", "failover.auto_enabled").Scan(&v) == nil {
		return v == "1"
	}
	return envDefault
}
