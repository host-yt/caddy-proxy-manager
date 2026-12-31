// Route update: one command that validates the FULL new state of a route
// against the owning service's allocation and its plan, shared by create and by
// every update transport (HPG-008). Owning a row is not permission to move it
// into any state.
package routes

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/reseller"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

var (
	// ErrRouteNotFound: no routes row with that id.
	ErrRouteNotFound = errors.New("route not found")
	// ErrPathNotInPlan / ErrSSLNotInPlan / ErrWebSocketNotInPlan: the requested
	// state needs a plan capability this service's plan does not have.
	ErrPathNotInPlan      = errors.New("plan does not permit path routing")
	ErrSSLNotInPlan       = errors.New("plan does not permit SSL")
	ErrWebSocketNotInPlan = errors.New("plan does not permit websockets")
	// ErrUnsafePlaceholder: a tenant string Caddy would expand as a placeholder
	// reading the node's env/filesystem (HPG-001).
	ErrUnsafePlaceholder = errors.New("value contains a placeholder that is not permitted")
)

// RouteState is the post-write shape of a route that the plan and the service's
// port allocation constrain. Create and the update paths validate the same
// struct so the rules exist once.
type RouteState struct {
	Kind         string // "" / "proxy" / "redirect"
	External     bool
	UpstreamPort int
	PathPrefix   string
	SSL          bool
	WebSocket    bool
	RedirectURL  string
}

// routePlan is the subset of services+plans the state check needs.
type routePlan struct {
	portStart, portEnd int
	ssl, ws, path      bool
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// ValidateRouteState checks a route's full new state against the owning
// service's plan. routeID is the row being written (0 on create) so the port
// collision check can ignore the row itself.
func (s *Service) ValidateRouteState(ctx context.Context, serviceID, routeID int64, st RouteState) error {
	return validateRouteState(ctx, s.DB, serviceID, routeID, st)
}

func validateRouteState(ctx context.Context, db rowQuerier, serviceID, routeID int64, st RouteState) error {
	var p routePlan
	err := db.QueryRowContext(ctx,
		`SELECT s.allowed_port_start, s.allowed_port_end, pl.ssl_enabled, pl.websocket_enabled,
		        pl.path_routing_enabled
		   FROM services s JOIN plans pl ON pl.id = s.plan_id WHERE s.id = ? LIMIT 1`,
		serviceID).Scan(&p.portStart, &p.portEnd, &p.ssl, &p.ws, &p.path)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrServiceNotFound
	}
	if err != nil {
		return fmt.Errorf("plan lookup: %w", err)
	}
	return checkRouteState(ctx, db, serviceID, routeID, st, p)
}

// checkRouteState is the rule set itself. Redirect routes never dial, external
// routes target the origin's own port, so neither is bound by the customer port
// allocation.
func checkRouteState(ctx context.Context, db rowQuerier, serviceID, routeID int64, st RouteState, p routePlan) error {
	if !caddyapi.ValidPathMatcher(st.PathPrefix) {
		return ErrUnsafePlaceholder
	}
	dials := st.Kind != "redirect" && !st.External
	if dials {
		if st.UpstreamPort < p.portStart || st.UpstreamPort > p.portEnd {
			return ErrPortOutOfRange
		}
		var used int
		if err := db.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM routes WHERE service_id = ? AND upstream_port = ? AND id <> ?",
			serviceID, st.UpstreamPort, routeID).Scan(&used); err != nil {
			return fmt.Errorf("port collision check: %w", err)
		}
		if used > 0 {
			return ErrPortInUse
		}
	}
	if strings.TrimSpace(st.PathPrefix) != "" && !p.path {
		return ErrPathNotInPlan
	}
	// External routes always serve their own cert, so the plan SSL flag cannot
	// switch them off (mirrors Create).
	if st.SSL && !p.ssl && !st.External {
		return ErrSSLNotInPlan
	}
	if st.WebSocket && !p.ws {
		return ErrWebSocketNotInPlan
	}
	if st.RedirectURL != "" {
		if err := ScreenTenantString(st.RedirectURL); err != nil {
			return err
		}
	}
	return nil
}

// RoutesOutsidePorts counts the service's dialing targets (same rule as
// checkRouteState) whose port falls outside [start,end]: each route's primary
// port plus its pool members and proxy location rules, which are gated by the
// same range on write. A range change must not leave them live on ports the
// service no longer owns. Run it on the tx that holds LockServicePortRange so no
// route write slips in before the range UPDATE.
func RoutesOutsidePorts(ctx context.Context, tx *sql.Tx, serviceID int64, start, end int) (int, error) {
	const q = `SELECT
	  (SELECT COUNT(*) FROM routes WHERE service_id = ? AND kind <> 'redirect'
	      AND COALESCE(upstream_external,0) = 0 AND (upstream_port < ? OR upstream_port > ?))
	+ (SELECT COUNT(*) FROM route_upstreams u JOIN routes r ON r.id = u.route_id
	    WHERE r.service_id = ? AND r.kind <> 'redirect' AND COALESCE(r.upstream_external,0) = 0
	      AND (u.port < ? OR u.port > ?))
	+ (SELECT COUNT(*) FROM route_location_rules l JOIN routes r ON r.id = l.route_id
	    WHERE r.service_id = ? AND r.kind <> 'redirect' AND l.action = 'proxy'
	      AND l.upstream_port IS NOT NULL AND (l.upstream_port < ? OR l.upstream_port > ?))`
	var n int
	err := tx.QueryRowContext(ctx, q,
		serviceID, start, end, serviceID, start, end, serviceID, start, end).Scan(&n)
	return n, err
}

func checkBackendPort(ctx context.Context, infra *streamguard.InfraTargets, host string, port int, nodeSide, bound bool, lookup hostLookup) error {
	if a := tunnelAddr(host); a.IsValid() {
		host = a.String()
	} else if bound && nodeSide {
		lookup = nil // The name belongs to the peer's resolver.
	}
	_, err := infra.PinHTTPBackendWithLookup(ctx, host, port, lookup)
	if streamguard.IsReservedPort(port) || (err != nil && (!nodeSide || !errors.Is(err, streamguard.ErrUnresolved))) {
		return fmt.Errorf("%w: upstream target is not allowed", ErrInvalidRouteField)
	}
	return nil
}

// PrepareRoutePort keeps DNS outside the transaction while ensuring the
// checked backend still matches the route when the port is written.
func PrepareRoutePort(ctx context.Context, db *sql.DB, serviceID, routeID int64) (func(*sql.Tx, int) error, error) {
	type backend struct {
		host, peer                          string
		redirect, external, nodeSide, bound bool
	}
	read := func(q rowQuerier, lock string) (backend, error) {
		var b backend
		err := q.QueryRowContext(ctx, //nolint:gosec // Fixed dialect lock clause.
			`SELECT COALESCE(NULLIF(r.backend_ip_override,''), p.assigned_ip, s.backend_ip),
			        COALESCE(p.assigned_ip,''), r.kind='redirect', r.upstream_external,
			        r.backend_resolve_node_side, r.via_wg_peer_id IS NOT NULL
			 FROM routes r JOIN services s ON s.id=r.service_id
			 LEFT JOIN customer_wg_peer p ON p.id=r.via_wg_peer_id
			 WHERE r.id=? AND s.id=?`+lock, routeID, serviceID).Scan(
			&b.host, &b.peer, &b.redirect, &b.external, &b.nodeSide, &b.bound)
		return b, err
	}
	b, err := read(db, "")
	if err != nil {
		return nil, err
	}
	infra, err := streamguard.LoadInfraTargets(ctx, db)
	if err != nil {
		return nil, errScreenUnavailable
	}
	host := strings.TrimSpace(tunnelBackendDial(b.external, b.nodeSide, b.host, b.peer))
	lookup := newBuildLookup()
	if !b.redirect && (!b.bound || !b.nodeSide) && !tunnelAddr(host).IsValid() {
		_, _ = lookup(ctx, host)
	}
	return func(tx *sql.Tx, port int) error {
		live, err := read(tx, store.ForUpdate())
		if err != nil {
			return err
		}
		if live != b {
			return ErrServiceChanged
		}
		if b.redirect {
			return nil
		}
		return checkBackendPort(ctx, infra, host, port, b.nodeSide, b.bound, lookup)
	}, nil
}

// LockServicePortRange row-locks the service and returns its port range. Route
// writes and range changes both take it, so neither commits against a stale range.
func LockServicePortRange(ctx context.Context, tx *sql.Tx, serviceID int64) (start, end int, err error) {
	err = tx.QueryRowContext(ctx,
		"SELECT allowed_port_start, allowed_port_end FROM services WHERE id = ?"+store.ForUpdate(),
		serviceID).Scan(&start, &end)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrServiceNotFound
	}
	return start, end, err
}

// ClonePort finds an unused port under the service lock. Disabled drafts
// reserve a port just like other routes. Redirects and external origins
// don't use the service's allocation.
func ClonePort(ctx context.Context, tx *sql.Tx, serviceID int64, st RouteState) (int, error) {
	if st.Kind == "redirect" || st.External {
		return st.UpstreamPort, nil
	}
	start, end, err := LockServicePortRange(ctx, tx, serviceID)
	if err != nil {
		return 0, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT upstream_port FROM routes WHERE service_id=?", serviceID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	used := make(map[int]bool)
	for rows.Next() {
		var port int
		if err := rows.Scan(&port); err != nil {
			return 0, err
		}
		used[port] = true
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for port := max(1, start); port <= min(65535, end); port++ {
		if !used[port] && !streamguard.IsReservedPort(port) {
			return port, checkPortQuota(ctx, tx, serviceID, port)
		}
	}
	return 0, ErrPortInUse
}

// CheckLockedPort re-validates a dialing route's allocation under the service
// lock. A clone may have reserved the port since the unlocked preflight.
func CheckLockedPort(ctx context.Context, tx *sql.Tx, serviceID, routeID int64, st RouteState) error {
	if st.Kind == "redirect" || st.External {
		return nil
	}
	start, end, err := LockServicePortRange(ctx, tx, serviceID)
	if err != nil {
		return err
	}
	if st.UpstreamPort < start || st.UpstreamPort > end {
		return ErrPortOutOfRange
	}
	var other int64
	err = tx.QueryRowContext(ctx, //nolint:gosec // Fixed dialect lock clause.
		"SELECT id FROM routes WHERE service_id=? AND upstream_port=? AND id<>? LIMIT 1"+store.ForUpdate(),
		serviceID, st.UpstreamPort, routeID).Scan(&other)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrPortInUse
}

// ScreenTenantString rejects a tenant-supplied string Caddy would expand as a
// placeholder reading the node's environment or filesystem. It is the write-time
// half of the screening the emission path already does; fail closed.
func ScreenTenantString(v string) error {
	if err := caddyapi.ScreenTenantTemplate(v); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePlaceholder, err)
	}
	return nil
}

// ScreenTenantText is the looser check for free-text and HTML values, where a
// stray brace is legitimate (CSS). Emission neutralizes what survives this, so
// the write-time job is only to tell the operator early about the obvious ones.
func ScreenTenantText(v string) error {
	if err := caddyapi.ScreenReplacerValue(v); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePlaceholder, err)
	}
	return nil
}

// UpdateInput is a partial route change: a nil field is left as it is.
type UpdateInput struct {
	Scope reseller.FeatureScope

	UpstreamPort *int
	PathPrefix   *string
	SSL          *bool
	WebSocket    *bool
	ForceHTTPS   *bool
	// Upstream scheme and per-route policy (nil = unchanged).
	UpstreamScheme *string
	// UpstreamSkipTLSVerify turns off backend certificate verification. The
	// caller must gate enabling it (super_admin only); disabling is always safe.
	UpstreamSkipTLSVerify *bool
	WAFEnabled            *bool
	WAFBlocking           *bool
	RateEnabled           *bool
	RateWindow            *string
	RateMaxEvents         *int
	RateKey               *string
	Balance               BalancePatch
}

// routePolicy is the scheme/WAF/rate-limit slice of a route row.
type routePolicy struct {
	Scheme              string
	SkipTLSVerify       bool
	WAF, WAFBlock, Rate bool
	RateWindow, RateKey string
	RateMaxEvents       int
}

// apply overlays in onto p and validates it with the same rules as the UI
// save, including the node-module gate for newly enabled features.
func (s *Service) applyPolicy(ctx context.Context, tx *sql.Tx, nodeID int64, external bool, p routePolicy, in UpdateInput) (routePolicy, error) {
	if in.UpstreamScheme != nil {
		sc := strings.ToLower(strings.TrimSpace(*in.UpstreamScheme))
		if sc != "http" && sc != "https" {
			return p, fmt.Errorf("%w: upstream_scheme must be http or https", ErrInvalidRouteField)
		}
		if external && sc != "https" {
			return p, fmt.Errorf("%w: external routes are always https", ErrInvalidRouteField)
		}
		p.Scheme = sc
	}
	if in.UpstreamSkipTLSVerify != nil {
		p.SkipTLSVerify = *in.UpstreamSkipTLSVerify
	}
	if in.WAFEnabled != nil {
		p.WAF = *in.WAFEnabled
	}
	if in.WAFBlocking != nil {
		p.WAFBlock = *in.WAFBlocking
	}
	if in.RateEnabled != nil {
		p.Rate = *in.RateEnabled
	}
	if in.RateWindow != nil {
		p.RateWindow = strings.TrimSpace(*in.RateWindow)
	}
	if in.RateMaxEvents != nil {
		p.RateMaxEvents = *in.RateMaxEvents
	}
	if in.RateKey != nil {
		p.RateKey = strings.TrimSpace(*in.RateKey)
	}
	if p.RateWindow == "" {
		p.RateWindow = "1m"
	}
	if p.RateMaxEvents <= 0 {
		p.RateMaxEvents = 100
	}
	if p.RateKey == "" {
		p.RateKey = "{http.request.remote.host}"
	}
	if p.RateMaxEvents > 1000000 {
		return p, fmt.Errorf("%w: rate_max_events must be 1-1000000", ErrInvalidRouteField)
	}
	// Leave unrelated edits and disabling available on older rows.
	if (in.RateWindow != nil || (in.RateEnabled != nil && p.Rate)) && !caddyapi.ValidRateWindow(p.RateWindow) {
		return p, fmt.Errorf("%w: invalid rate_window (e.g. 1m, 30s)", ErrInvalidRouteField)
	}
	if err := caddyapi.ScreenTenantRateKey(p.RateKey); err != nil {
		return p, fmt.Errorf("%w: rate_key: %v", ErrInvalidRouteField, err)
	}
	// Never enable a feature the node's Caddy build lacks (probe wins over env flag).
	if (in.WAFEnabled != nil && p.WAF) || (in.RateEnabled != nil && p.Rate) {
		var pWAF, pRate sql.NullBool
		_ = tx.QueryRowContext(ctx,
			`SELECT CASE WHEN modules_probed_at IS NOT NULL THEN has_waf END,
			        CASE WHEN modules_probed_at IS NOT NULL THEN has_rate_limit END
			   FROM caddy_nodes WHERE id = ?`, nodeID).Scan(&pWAF, &pRate)
		effWAF, effRate := s.WAFModuleAvailable, s.RateLimitModuleAvailable
		if pWAF.Valid {
			effWAF = pWAF.Bool
		}
		if pRate.Valid {
			effRate = pRate.Bool
		}
		if in.WAFEnabled != nil && p.WAF && !effWAF {
			return p, fmt.Errorf("%w: WAF needs the coraza-caddy module on the node", ErrInvalidRouteField)
		}
		if in.RateEnabled != nil && p.Rate && !effRate {
			return p, fmt.Errorf("%w: rate limiting needs the caddy-ratelimit module on the node", ErrInvalidRouteField)
		}
	}
	return p, nil
}

// UpdateRoute applies a partial change after validating the resulting FULL
// state against the current plan. Returns changed=false when the request writes
// nothing new to an existing, authorized route - a no-op is a success, not a
// 404 (HPG-019). clientID 0 means an admin/API context (no ownership check).
func (s *Service) UpdateRoute(ctx context.Context, clientID, routeID int64, in UpdateInput) (bool, error) {
	if s == nil || s.DB == nil {
		return false, errors.New("route service not ready")
	}
	var (
		ownerClient, serviceID, nodeID int64
		kind, domain                   string
		external, enforced             int
		curPort                        int
		curPath                        string
		curSSL, curWS, curForce        int
		cur                            routePolicy
		curBalance                     BalanceSettings
		curCookieSecret                string
	)
	// Scoped feature checks lock the client. Match creation's client-before-service
	// order and recheck the preflight ownership under those locks.
	switch err := s.DB.QueryRowContext(ctx, `SELECT r.service_id, s.client_id FROM routes r
		JOIN services s ON s.id=r.service_id WHERE r.id=?`, routeID).Scan(&serviceID, &ownerClient); {
	case errors.Is(err, sql.ErrNoRows):
		return false, ErrRouteNotFound
	case err != nil:
		return false, fmt.Errorf("route lookup: %w", err)
	}
	var checkPort func(*sql.Tx, int) error
	if in.UpstreamPort != nil {
		if clientID != 0 && ownerClient != clientID {
			return false, ErrServiceNotYours
		}
		var err error
		checkPort, err = PrepareRoutePort(ctx, s.DB, serviceID, routeID)
		if err != nil {
			return false, err
		}
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer rollbackRouteWrite(tx)
	in.Scope.Limited = in.Scope.Limited || clientID != 0
	if in.Scope.Limited || in.Scope.ResellerID != 0 {
		if err := lockCreateOwner(ctx, tx, ownerClient, serviceID); err != nil {
			return false, err
		}
	} else if _, _, err := LockServicePortRange(ctx, tx, serviceID); err != nil {
		return false, err
	}
	scan := []any{&ownerClient, &nodeID, &kind, &domain, &external, &enforced,
		&curPort, &curPath, &curSSL, &curWS, &curForce,
		&cur.Scheme, &cur.SkipTLSVerify, &cur.WAF, &cur.WAFBlock, &cur.Rate, &cur.RateWindow, &cur.RateMaxEvents, &cur.RateKey,
		&curCookieSecret}
	switch err := tx.QueryRowContext(ctx, //nolint:gosec // Fixed columns and dialect lock clause.
		`SELECT sv.client_id, COALESCE(r.caddy_node_id,0), r.kind, r.domain,
		        COALESCE(r.upstream_external,0), COALESCE(r.require_client_cert,0),
		        r.upstream_port, COALESCE(r.path_prefix,''), COALESCE(r.ssl_enabled,0),
		        COALESCE(r.websocket,0), COALESCE(r.force_https,0),
		        r.upstream_scheme, COALESCE(r.upstream_skip_tls_verify,0), COALESCE(r.waf_enabled,0), COALESCE(r.waf_blocking,0),
		        COALESCE(r.rate_enabled,0), COALESCE(r.rate_window,''), COALESCE(r.rate_max_events,0), COALESCE(r.rate_key,''),
		        COALESCE(r.lb_cookie_secret,''), `+BalanceColumns+`
		   FROM routes r JOIN services sv ON sv.id = r.service_id
		  WHERE r.id = ? AND r.service_id = ?`+store.ForUpdate(),
		routeID, serviceID,
	).Scan(append(scan, curBalance.ScanArgs()...)...); {
	case errors.Is(err, sql.ErrNoRows):
		return false, ErrRouteNotFound
	case err != nil:
		return false, fmt.Errorf("route lookup: %w", err)
	}
	if clientID != 0 && ownerClient != clientID {
		return false, ErrServiceNotYours
	}

	next := RouteState{
		Kind: kind, External: external == 1, UpstreamPort: curPort, PathPrefix: curPath,
		SSL: curSSL == 1, WebSocket: curWS == 1,
	}
	if in.UpstreamPort != nil {
		next.UpstreamPort = *in.UpstreamPort
	}
	if in.PathPrefix != nil {
		if !caddyapi.ValidPathMatcher(*in.PathPrefix) {
			return false, ErrUnsafePlaceholder
		}
		p, valid := NormalizePathPrefix(*in.PathPrefix)
		if !valid {
			return false, ErrInvalidDomain
		}
		next.PathPrefix = p
	}
	if in.SSL != nil {
		next.SSL = *in.SSL
	}
	if in.WebSocket != nil {
		next.WebSocket = *in.WebSocket
	}
	// mTLS rides on the route's TLS connection policy: an enforced host without
	// TLS serves either wide open or 503. Rejected here and again atomically in
	// the UPDATE's WHERE, which is what keeps a concurrent "enable mTLS" honest.
	if enforced == 1 && !next.SSL {
		return false, ErrMTLSNeedsTLS
	}
	nextForce := curForce == 1
	if in.ForceHTTPS != nil {
		nextForce = *in.ForceHTTPS
	}
	nextForce = nextForce || enforced == 1

	// Lock the hostname before validateRouteState opens a read snapshot.
	var newPath any
	if next.PathPrefix != curPath {
		if err := CheckRouteClaim(ctx, tx, ownerClient, routeID, domain, next.PathPrefix); err != nil {
			return false, err
		}
		newPath = next.PathPrefix
	}
	if err := validateRouteState(ctx, tx, serviceID, routeID, next); err != nil {
		return false, err
	}
	if checkPort != nil {
		if err := checkPort(tx, next.UpstreamPort); err != nil {
			return false, err
		}
	}
	pol, err := s.applyPolicy(ctx, tx, nodeID, external == 1, cur, in)
	if err != nil {
		return false, err
	}
	// Only a request that touches the limiter is held to the plan cap, so an
	// older over-cap route (clamped at build time) can still be edited.
	if in.RateEnabled != nil || in.RateWindow != nil || in.RateMaxEvents != nil {
		if err := checkPlanRate(ctx, tx, serviceID, pol.Rate, pol.RateWindow, pol.RateMaxEvents); err != nil {
			return false, err
		}
	}
	// Compare against stored values, not the defaulted ones, so an untouched
	// route with empty rate columns stays a no-op.
	polChanged := pol.Scheme != cur.Scheme || pol.SkipTLSVerify != cur.SkipTLSVerify || pol.WAF != cur.WAF || pol.WAFBlock != cur.WAFBlock || pol.Rate != cur.Rate ||
		(in.RateWindow != nil && pol.RateWindow != cur.RateWindow) ||
		(in.RateMaxEvents != nil && pol.RateMaxEvents != cur.RateMaxEvents) ||
		(in.RateKey != nil && pol.RateKey != cur.RateKey)
	if !polChanged {
		pol.RateWindow, pol.RateMaxEvents, pol.RateKey = cur.RateWindow, cur.RateMaxEvents, cur.RateKey
	}

	balance, err := in.Balance.Apply(curBalance, s.WeightedLBAvailable)
	if err != nil {
		return false, err
	}
	cookieSecret := curCookieSecret
	if in.Balance.LBCookieSecret != nil {
		cookieSecret, err = s.balanceCookieSecret(in.Balance.LBCookieSecret)
		if err != nil {
			return false, fmt.Errorf("encrypt load-balancing cookie secret: %w", err)
		}
	}
	balanceChanged := balance != curBalance || cookieSecret != curCookieSecret

	// Nothing new to write: an authorized no-op is a success. Checked before the
	// UPDATE because MySQL reports 0 affected rows for a write that changes
	// nothing (no clientFoundRows), which is not "row missing".
	if next.UpstreamPort == curPort && next.PathPrefix == curPath &&
		next.SSL == (curSSL == 1) && next.WebSocket == (curWS == 1) && nextForce == (curForce == 1) && !polChanged && !balanceChanged {
		return false, nil
	}

	in.Scope.ClientID = ownerClient
	features, err := LockFeatures(ctx, tx, in.Scope, serviceID, routeID)
	if err != nil {
		return false, err
	}
	// An unrelated patch must preserve a concurrent prefix correction.
	res, err := tx.ExecContext(ctx,
		`UPDATE routes SET upstream_port=?, path_prefix=COALESCE(?, path_prefix), ssl_enabled=?, websocket=?,
		        force_https=(? OR COALESCE(require_client_cert,0)), upstream_scheme=?,
		        upstream_skip_tls_verify=?, waf_enabled=?, waf_blocking=?, rate_enabled=?, rate_window=?, rate_max_events=?, rate_key=?,
		        lb_policy=?, lb_header_field=?, lb_cookie_name=?, lb_cookie_secret=?,
		        health_active_uri=?, health_active_interval=?, health_active_timeout=?, health_active_status=?, health_active_fails=?,
		        health_passive_enabled=?, health_passive_fail_dur=?, health_passive_max_fail=?,
		        lb_try_duration_ms=?, lb_try_interval_ms=?, updated_at=NOW()
		  WHERE id=? AND (? OR COALESCE(require_client_cert,0)=0)`,
		next.UpstreamPort, newPath, next.SSL, next.WebSocket, nextForce, pol.Scheme,
		pol.SkipTLSVerify, pol.WAF, pol.WAFBlock, pol.Rate, pol.RateWindow, pol.RateMaxEvents, pol.RateKey,
		balance.LBPolicy, balance.LBHeaderField, balance.LBCookieName, cookieSecret,
		balance.HealthURI, balance.HealthInterval, balance.HealthTimeout, balance.HealthStatus, balance.HealthFails,
		balance.HealthPassive, balance.HealthFailDur, balance.HealthMaxFails, balance.LBTryDuration, balance.LBTryInterval,
		routeID, next.SSL)
	if err != nil {
		if strings.Contains(err.Error(), "Duplicate entry") || strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return false, ErrDomainTaken
		}
		return false, fmt.Errorf("route update: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// Either the row went away or the mTLS guard held the write back; a
		// re-read that fails still rejects.
		var live int
		switch err := tx.QueryRowContext(ctx,
			"SELECT COALESCE(require_client_cert,0) FROM routes WHERE id = ?", routeID).Scan(&live); {
		case errors.Is(err, sql.ErrNoRows):
			return false, ErrRouteNotFound
		case err != nil:
			return false, fmt.Errorf("route update: %w", err)
		case live == 1 && !next.SSL:
			return false, ErrMTLSNeedsTLS
		}
		// Row exists, guard did not fire: another writer already stored this
		// exact state. Still a no-op success.
		return false, nil
	}
	if err := features.Check(ctx, tx, routeID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("route update: %w", err)
	}
	s.SchedulePushForRoute(ctx, routeID)
	return true, nil
}
