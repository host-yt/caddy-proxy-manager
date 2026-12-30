package routes

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/wafevents"
)

// ValidWAFRuleID requires canonical IDs so event lookups match the node.
func ValidWAFRuleID(id string) bool {
	normalized, ok := caddyapi.NormalizeWAFRuleID(id)
	return ok && normalized == id
}

// loadWAFSuppressions returns the active suppressions once per build. A read
// error fails the build: pushing without them would re-enable suppressed rules.
func (s *Service) loadWAFSuppressions(ctx context.Context) ([]wafevents.Suppression, error) {
	if s.DB == nil {
		return nil, nil
	}
	sups, err := wafevents.New(func() *sql.DB { return s.DB }).ListSuppressions(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("waf suppressions load: %w", err)
	}
	return sups, nil
}

// wafSuppressionDirectives renders SecRuleRemoveById lines for the suppressions
// that apply to routeID (global or scoped to it). A suppressed rule must stop
// blocking on the node, not just disappear from the events page (#14).
func wafSuppressionDirectives(sups []wafevents.Suppression, routeID int64) string {
	var b strings.Builder
	seen := map[string]bool{}
	for _, sup := range sups {
		if sup.RouteID.Valid && sup.RouteID.Int64 != routeID {
			continue
		}
		id, ok := caddyapi.NormalizeWAFRuleID(strings.TrimSpace(sup.RuleID))
		if !ok || seen[id] {
			continue
		}
		seen[id] = true
		b.WriteString("SecRuleRemoveById ")
		b.WriteString(id)
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// appendWAFDirectives joins the operator's directives with generated ones,
// keeping both after the CRS include (see caddyapi.BuildRoute).
func appendWAFDirectives(base, extra string) string {
	base = strings.TrimSpace(base)
	if extra == "" {
		return base
	}
	if base == "" {
		return extra
	}
	return base + "\n" + extra
}

// DetachRetiredRouteID also covers IDs freed before delete-time cleanup.
// Keep WAF history unlinked and discard traffic attributed only by route ID.
func DetachRetiredRouteID(ctx context.Context, tx *sql.Tx, routeID int64) error {
	// Only SQLite reuses route IDs. Avoid scans and gap locks on MariaDB.
	if store.Driver() != "sqlite3" {
		return nil
	}
	// In-flight writers must distinguish the new route from its predecessor.
	if _, err := tx.ExecContext(ctx, "UPDATE routes SET route_binding = hex(randomblob(16)) WHERE id = ?", routeID); err != nil {
		return err
	}
	if err := detachDeletedRoute(ctx, tx, routeID); err != nil {
		return fmt.Errorf("detach retired route: %w", err)
	}
	for _, q := range []string{
		"DELETE FROM waf_rule_suppressions WHERE route_id = ?",
		"DELETE FROM host_access_log WHERE route_id = ?",
		"DELETE FROM log_rollups WHERE route_id = ?",
	} {
		if _, err := tx.ExecContext(ctx, q, routeID); err != nil {
			return fmt.Errorf("drop retired route data: %w", err)
		}
	}
	return nil
}
