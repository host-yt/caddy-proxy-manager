package store

// NodeLive is the SQL predicate for a caddy_nodes row that may receive config
// pushes and health probes: enabled and approved. alias is the table alias
// ("n") or "" for an unaliased query.
func NodeLive(alias string) string {
	if alias != "" {
		alias += "."
	}
	return alias + "is_enabled = 1 AND " + alias + "approved_at IS NOT NULL"
}
