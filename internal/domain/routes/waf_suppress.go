package routes

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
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

// DetachRetiredRouteID unlinks WAF rows left behind by a deleted route whose
// numeric ID a new route has just taken. waf_events and waf_rule_suppressions
// hold route_id as a soft reference (no FK), and SQLite's INTEGER PRIMARY KEY
// reuses the highest ID after it is deleted, so without this the new route's
// owner would read the old route's history and inherit its rule suppressions.
// History is kept (route_id NULL, visible to super_admin); a stale route-scoped
// suppression is dropped. Run it in the transaction that inserted routeID; on
// MariaDB (IDs never reused) it matches nothing.
func DetachRetiredRouteID(ctx context.Context, tx *sql.Tx, routeID int64) error {
	if _, err := tx.ExecContext(ctx, `UPDATE waf_events SET route_id = NULL WHERE route_id = ?`, routeID); err != nil {
		return fmt.Errorf("detach retired waf events: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM waf_rule_suppressions WHERE route_id = ?`, routeID); err != nil {
		return fmt.Errorf("drop retired waf suppressions: %w", err)
	}
	return nil
}
