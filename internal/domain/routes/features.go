package routes

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/reseller"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

type featureState struct {
	domain, aliases, path, zone string
	ssl, ws, wildcard, strip    bool
	external, waf, block        bool
	cache, public, rate         bool
	weighted                    bool
	origin, mode, ip, rules     string
	geo, countries, continents  string
	window, key                 string
	events, ttl, port           int
	locations, upstreams        map[string]bool
}

func (in CreateInput) checkFeatures(ctx context.Context, tx *sql.Tx, clientID, rid, nodeGroupID int64) error {
	if in.Scope.ResellerID != 0 && in.Scope.ResellerID != rid {
		return ErrServiceNotYours
	}
	if rid == 0 || (clientID == 0 && !in.Scope.Limited && in.Scope.ResellerID == 0) {
		return nil
	}
	if err := reseller.RequireNodeGroup(ctx, tx, rid, nodeGroupID); err != nil {
		return err
	}
	return reseller.RequireFeatures(ctx, tx, rid, in.RequiredFeatures()...)
}

// RequiredFeatures also lets self-provisioning check grants before creating a service.
func (in CreateInput) RequiredFeatures() []string {
	next := featureState{
		ssl: in.SSL || in.External, ws: in.WebSocket, external: in.External, wildcard: in.WildcardEnabled,
		path: strings.TrimSpace(in.PathPrefix), waf: in.EnableWAF, rate: in.EnableRate,
	}
	return next.added(featureState{})
}

// FeatureEdit compares the actual stored values on both sides of a write.
// An existing feature may be retained or narrowed after a package change.
type FeatureEdit struct {
	rid int64
	old featureState
}

// LockFeatures reads the current feature set before an edit.
func LockFeatures(ctx context.Context, tx *sql.Tx, scope reseller.FeatureScope, serviceID, routeID int64) (FeatureEdit, error) {
	rid, err := scope.ServiceOwner(ctx, tx, serviceID)
	if err != nil || rid == 0 {
		return FeatureEdit{}, err
	}
	old, err := readFeatures(ctx, tx, routeID)
	return FeatureEdit{rid: rid, old: old}, err
}

// CheckClonedFeatures treats the entire copy as new usage.
func CheckClonedFeatures(ctx context.Context, tx *sql.Tx, routeID, rid int64) error {
	var groupID int64
	var egressOK bool
	if err := tx.QueryRowContext(ctx, `SELECT s.node_group_id,
		COALESCE(r.outbound_ip_mode,'default') NOT IN ('fixed','random') OR p.allow_egress_ip=1
		FROM routes r JOIN services s ON s.id=r.service_id JOIN plans p ON p.id=s.plan_id
		WHERE r.id=?`, routeID).Scan(&groupID, &egressOK); err != nil {
		return err
	}
	if !egressOK {
		return reseller.ErrPlanBounds{Reason: "plan does not allow custom egress IP"}
	}
	if err := reseller.RequireNodeGroup(ctx, tx, rid, groupID); err != nil {
		return err
	}
	return (FeatureEdit{rid: rid}).Check(ctx, tx, routeID)
}

// Check validates the saved values before commit.
func (e FeatureEdit) Check(ctx context.Context, tx *sql.Tx, routeID int64) error {
	if e.rid == 0 {
		return nil
	}
	next, err := readFeatures(ctx, tx, routeID)
	if err != nil {
		return err
	}
	return reseller.RequireFeatures(ctx, tx, e.rid, next.added(e.old)...)
}

func readFeatures(ctx context.Context, tx *sql.Tx, id int64) (featureState, error) {
	var f featureState
	err := tx.QueryRowContext(ctx, //nolint:gosec // Fixed dialect lock clause.
		`SELECT LOWER(domain), LOWER(COALESCE(aliases,'')), COALESCE(path_prefix,''), strip_path_prefix, ssl_enabled, websocket,
		        wildcard_enabled, LOWER(COALESCE(wildcard_zone,'')), upstream_external,
		        COALESCE(backend_ip_override,''), upstream_port, waf_enabled, waf_blocking, COALESCE(waf_directives,''),
		        cache_enabled, cache_public, CASE WHEN cache_ttl_secs>0 THEN cache_ttl_secs ELSE 60 END, COALESCE(geo_mode,'off'),
		        COALESCE(geo_countries,''), COALESCE(geo_continents,''), rate_enabled,
		        COALESCE(NULLIF(rate_window,''),'1m'), COALESCE(NULLIF(rate_max_events,0),100),
		        COALESCE(NULLIF(rate_key,''),'{http.request.remote.host}'), COALESCE(lb_policy,'')='weighted_round_robin',
		        COALESCE(outbound_ip_mode,'default'), COALESCE(outbound_ip,'')
		   FROM routes WHERE id=?`+store.ForUpdate(), id).Scan(
		&f.domain, &f.aliases, &f.path, &f.strip, &f.ssl, &f.ws, &f.wildcard, &f.zone, &f.external,
		&f.origin, &f.port, &f.waf, &f.block, &f.rules, &f.cache, &f.public, &f.ttl, &f.geo,
		&f.countries, &f.continents, &f.rate, &f.window, &f.events, &f.key, &f.weighted, &f.mode, &f.ip)
	if err != nil {
		return f, err
	}
	// Compare the values the form and emitter actually use on legacy rows.
	f.rules = strings.TrimSpace(f.rules)
	if f.mode != "fixed" {
		f.ip = ""
	}
	// Two queries, not a UNION: the tables can differ in collation on MariaDB.
	if f.locations, err = stringSet(ctx, tx, "SELECT path_glob FROM route_location_rules WHERE route_id=?", id); err != nil {
		return f, err
	}
	f.upstreams, err = stringSet(ctx, tx, "SELECT CONCAT(host,':',port) FROM route_upstreams WHERE route_id=? AND enabled=1", id)
	return f, err
}

func stringSet(ctx context.Context, tx *sql.Tx, query string, id int64) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, query, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	set := make(map[string]bool)
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		set[value] = true
	}
	return set, rows.Err()
}

func addedCSV(next, old string) bool {
	seen := make(map[string]bool)
	for _, value := range strings.Split(old, ",") {
		seen[strings.ToUpper(strings.TrimSpace(value))] = true
	}
	for _, value := range strings.Split(next, ",") {
		value = strings.ToUpper(strings.TrimSpace(value))
		if value != "" && !seen[value] {
			return true
		}
	}
	return false
}

func addedKeys(next, old map[string]bool, locations bool) bool {
nextKey:
	for k := range next {
		if old[k] {
			continue
		}
		if locations {
			for pattern := range old {
				// Location subtrees also match their exact base path.
				base, subtree := strings.CutSuffix(pattern, "/*")
				if pattern == "/" || (subtree && (k == base || strings.HasPrefix(k, base+"/"))) {
					continue nextKey
				}
			}
		}
		return true
	}
	return false
}

// A stripped external prefix can match both an exact path and a subtree.
// Each new matcher must fit inside a previous one to retain existing grants.
func (f featureState) widensPath(old featureState) bool {
	if old.path == "" || old.path == "/" {
		return false
	}
	if f.path == "" {
		return true
	}
	previous := caddyapi.RoutePathMatchers(old.path, old.external, old.strip)
nextPath:
	for _, path := range caddyapi.RoutePathMatchers(f.path, f.external, f.strip) {
		for _, pattern := range previous {
			if pattern == path {
				continue nextPath
			}
			if prefix, ok := strings.CutSuffix(pattern, "*"); ok && strings.HasPrefix(path, prefix) {
				continue nextPath
			}
		}
		return true
	}
	return false
}

func (f featureState) hosts() map[string]bool {
	hosts := make(map[string]bool)
	for _, host := range splitHostList(f.domain + "," + f.aliases) {
		hosts[host] = true
	}
	return hosts
}

func (f featureState) added(old featureState) []string {
	wider := addedKeys(f.hosts(), old.hosts(), false) || f.widensPath(old)
	out := make([]string, 0, len(reseller.KnownFeatures))
	require := func(name string, enabled, changed bool) {
		if enabled && (wider || changed) {
			out = append(out, name)
		}
	}
	require("ssl", f.ssl, !old.ssl)
	require("websocket", f.ws, !old.ws)
	require("path", f.path != "" || len(f.locations) > 0, (f.path != "" && old.path == "") || addedKeys(f.locations, old.locations, true))
	newWildcard := !old.wildcard || f.zone != old.zone || (f.ssl && !old.ssl)
	require("wildcard", f.wildcard, newWildcard)
	require("dns01", f.wildcard, newWildcard)
	require("external", f.external, !old.external || f.origin != old.origin || f.port != old.port)
	require("waf", f.waf, !old.waf || (f.block && !old.block) || (f.rules != "" && f.rules != old.rules))
	require("geo", f.geo == "allow" || f.geo == "deny", f.geo != old.geo ||
		addedCSV(f.countries, old.countries) || addedCSV(f.continents, old.continents))
	require("cache", f.cache, !old.cache || (f.public && !old.public) || f.ttl > old.ttl)
	require("weighted_lb", f.weighted, !old.weighted || addedKeys(f.upstreams, old.upstreams, false))
	window, err := time.ParseDuration(f.window)
	previous, prevErr := time.ParseDuration(old.window)
	shorter := f.window != old.window && (err != nil || prevErr != nil || window < previous)
	require("rate_limit", f.rate, !old.rate || shorter || f.key != old.key || f.events > old.events)
	require("egress", f.mode == "fixed" || f.mode == "random", f.mode != old.mode || f.ip != old.ip)
	return out
}
