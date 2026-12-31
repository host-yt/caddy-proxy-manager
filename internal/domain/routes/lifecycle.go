// Route lifecycle: create, ownership proof, delete, and the state machine
// that walks a new route to 'active'.
package routes

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/crc32"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/dns"
	"github.com/host-yt/caddy-proxy-manager/internal/quota"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

// LockedCAValid keeps the selected certificate stable through the route write.
func LockedCAValid(ctx context.Context, tx *sql.Tx, id int64, pem string) bool {
	var current string
	//nolint:gosec // ForUpdate adds only the driver's fixed lock clause.
	return id > 0 && pem != "" && tx.QueryRowContext(ctx,
		"SELECT cert_pem FROM mtls_cas WHERE id = ? AND status = 'active'"+store.ForUpdate(), id,
	).Scan(&current) == nil && current == pem
}

// Create inserts a route, picks a node, runs DNS pre-check synchronously
// (best-effort), and pushes the node config to Caddy. Returns the new
// route id.
func (s *Service) Create(ctx context.Context, clientID int64, in CreateInput) (int64, error) {
	return s.create(ctx, clientID, in, nil)
}

// ServiceProvisioner resolves or inserts both rows in the route's transaction.
type ServiceProvisioner func(*sql.Tx) (clientID, serviceID int64, err error)

// CreateWithService provisions an admin's self-client and subscription atomically
// with the route. A tenant must prove domain ownership even on first use.
func (s *Service) CreateWithService(ctx context.Context, in CreateInput, provision ServiceProvisioner) (int64, error) {
	if provision == nil {
		return 0, ErrServiceNotYours
	}
	return s.create(ctx, 0, in, provision)
}

func (s *Service) create(ctx context.Context, clientID int64, in CreateInput, provision ServiceProvisioner) (int64, error) {
	balance, err := in.Balance.Apply(defaultBalanceSettings(), s.WeightedLBAvailable)
	if err != nil {
		return 0, err
	}
	cookieSecret, err := s.balanceCookieSecret(in.Balance.LBCookieSecret)
	if err != nil {
		return 0, fmt.Errorf("encrypt load-balancing cookie secret: %w", err)
	}
	domain := strings.ToLower(strings.TrimSpace(in.Domain))
	if !ValidDomain(domain) {
		return 0, ErrInvalidDomain
	}
	// Report braces first because the portal overlap check treats "{" as a wildcard.
	if !caddyapi.ValidPathMatcher(in.PathPrefix) {
		return 0, ErrUnsafePlaceholder
	}
	pathPrefix, validPath := NormalizePathPrefix(in.PathPrefix)
	if !validPath {
		return 0, ErrInvalidDomain
	}
	// Both are emitted into the Caddy config, so an unsafe placeholder here
	// quarantines the route at the next push. Every caller comes through
	// Create - including the NPM import, which reads them out of an uploaded
	// file - so refuse the value at the write, never strip it silently.
	if err := firstErrOf(
		ScreenTenantString(in.RedirectURL),
		ScreenTenantString(strings.TrimSpace(in.UpstreamHostHeader)),
	); err != nil {
		return 0, err
	}

	upstreamPath, err := cleanRewrite(in, pathPrefix)
	if err != nil {
		return 0, err
	}

	var externalHost, encSecret string
	if in.External {
		externalHost = strings.ToLower(strings.TrimSpace(in.ExternalHost))
		if in.UpstreamPort == 0 {
			in.UpstreamPort = 443
		}
	}
	// Provisioning may take SQLite's only connection.
	var infra *streamguard.InfraTargets
	if !in.External && in.Kind != "redirect" {
		infra, err = streamguard.LoadInfraTargets(ctx, s.DB)
		if err != nil {
			return 0, errScreenUnavailable
		}
	}
	var db placementQueries = s.DB
	var tx *sql.Tx
	if provision != nil {
		// Screening reads the allowlist and infrastructure through s.DB and
		// can do DNS lookups. Finish before taking SQLite's only connection.
		if in.External {
			if err := s.checkExternalTarget(ctx, externalHost, in.UpstreamPort); err != nil {
				return 0, err
			}
		}
		// Provisioning can read quotas before waiting for a hostname lock.
		// Check claims against all commits visible after the wait.
		var opts *sql.TxOptions
		if store.ForUpdate() != "" {
			opts = &sql.TxOptions{Isolation: sql.LevelReadCommitted}
		}
		tx, err = s.DB.BeginTx(ctx, opts)
		if err != nil {
			return 0, err
		}
		defer rollbackRouteWrite(tx)
		clientID, in.ServiceID, err = provision(tx)
		if err != nil {
			return 0, err
		}
		if clientID <= 0 {
			return 0, ErrServiceNotYours
		}
		db = tx
	}

	// Verify service ownership + read port range + node_group + plan.
	var (
		backendIP    string
		portStart    int
		portEnd      int
		ownerClient  int64
		nodeGroupID  int64
		planSSL      bool
		planWS       bool
		planPath     bool
		planWild     bool
		planExtProxy bool
	)
	err = db.QueryRowContext(ctx,
		`SELECT s.client_id, s.backend_ip, s.allowed_port_start, s.allowed_port_end, s.node_group_id,
		        p.ssl_enabled, p.websocket_enabled, p.path_routing_enabled, p.wildcard_enabled,
		        p.external_proxy_enabled
		 FROM services s JOIN plans p ON p.id = s.plan_id
		 WHERE s.id = ? LIMIT 1`,
		in.ServiceID,
	).Scan(&ownerClient, &backendIP, &portStart, &portEnd, &nodeGroupID, &planSSL, &planWS, &planPath, &planWild, &planExtProxy)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrServiceNotYours
	}
	if err != nil {
		return 0, fmt.Errorf("service lookup: %w", err)
	}
	// 0 clientID means "called from admin/API context" - allow.
	if clientID != 0 && ownerClient != clientID {
		return 0, ErrServiceNotYours
	}
	if provision != nil && !in.Scope.Limited && in.Scope.ResellerID == 0 {
		clientID = 0 // Only a platform admin's self-provisioned route is trusted.
	}
	// External-HTTPS-upstream setup (admin-only). Validate the FQDN against
	// the allowlist (primary open-relay defense) and force the route shape:
	// https proxy to the origin's :443, its own cert via On-Demand TLS.
	if in.External {
		// Per-plan gate. Admin/API context (clientID==0) still requires the
		// plan flag; the admin-self plan is kind='npm' which the migration
		// sets external_proxy_enabled=1, so super_admin works out of the box.
		if !planExtProxy {
			return 0, ErrExternalNotInPlan
		}
		if provision == nil {
			if err := s.checkExternalTarget(ctx, externalHost, in.UpstreamPort); err != nil {
				return 0, err
			}
		}
		in.Kind = "proxy"
		in.UpstreamScheme = "https"
		in.SSL = true
		if in.ProxySecretPlain != "" {
			if s.EncryptSecret == nil {
				return 0, fmt.Errorf("external route secret encryption not configured")
			}
			encSecret, err = s.EncryptSecret(in.ProxySecretPlain)
			if err != nil {
				return 0, fmt.Errorf("encrypt proxy secret: %w", err)
			}
		}
	}

	// Redirect routes have no upstream; skip the port-range check and
	// store port=0 so the column (NOT NULL) stays valid. External routes
	// target the origin's port (443), not the customer range, so skip too.
	if in.Kind == "redirect" {
		in.UpstreamPort = 0
		if in.RedirectURL == "" {
			return 0, fmt.Errorf("redirect_url is required for redirect routes")
		}
		switch in.RedirectCode {
		case 0:
			in.RedirectCode = 308
		case 301, 302, 307, 308:
		default:
			return 0, fmt.Errorf("redirect_code must be 301/302/307/308")
		}
	}
	// Plan flags constrain customer choice. External routes always need their
	// own cert (the node domain), so the plan SSL flag can't disable them.
	if !planSSL && !in.External {
		in.SSL = false
	}
	if !planWS {
		in.WebSocket = false
	}
	// Same allocation rules the update paths enforce, from one implementation:
	// port range, port collision, path routing and the plan feature flags.
	if err := checkRouteState(ctx, db, in.ServiceID, 0, RouteState{
		Kind: in.Kind, External: in.External, UpstreamPort: in.UpstreamPort,
		PathPrefix: pathPrefix, SSL: in.SSL, WebSocket: in.WebSocket,
		RedirectURL: in.RedirectURL,
	}, routePlan{portStart: portStart, portEnd: portEnd, ssl: planSSL, ws: planWS, path: planPath}); err != nil {
		return 0, err
	}
	// Domain quotas (plan max_domains, reseller aggregate) are enforced inside
	// the insert transaction below.

	// Wildcard DNS-01: plan-gated for customers (admin clientID==0 bypasses,
	// like External). Require an enabled dns_providers row for the zone (else
	// the cert can never issue) and that the domain is the zone or a subdomain
	// of it (else *.zone would not cover it). DNS A/AAAA is still required for
	// the host data-plane and is checked later in advanceRoute.
	var wildcardZone string
	if in.WildcardEnabled {
		if clientID != 0 && !planWild {
			return 0, fmt.Errorf("plan does not permit wildcard certificates")
		}
		wildcardZone = strings.ToLower(strings.TrimSpace(in.WildcardZone))
		if wildcardZone == "" || !validDomain(wildcardZone) {
			return 0, ErrWildcardZoneMismatch
		}
		if domain != wildcardZone && !strings.HasSuffix(domain, "."+wildcardZone) {
			return 0, ErrWildcardZoneMismatch
		}
		var n int
		if err := db.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM dns_providers WHERE name = ?", wildcardZone).Scan(&n); err != nil || n == 0 {
			return 0, ErrWildcardNoProvider
		}
	}

	// mTLS: enforcement without TLS or without a usable anchor emits no
	// client-auth policy, so the host would come up either open (fail_open)
	// or as a blanket deny. Refuse here - the one choke point every create
	// path goes through, and the point where in.SSL has settled: the external
	// force-on and the plan gate above are the only writers of it.
	var caPEM string
	mtlsCAID := in.MTLSCAID
	if !in.RequireClientCert {
		mtlsCAID = 0 // an anchor with no enforcement is dead state
	} else {
		if !in.SSL {
			return 0, ErrMTLSNeedsTLS
		}
		// The node redirects :80 for an enforced host regardless (BuildRoute
		// derives it); store the same so the row reads as what is served.
		in.ForceHTTPS = true
		if err := db.QueryRowContext(ctx,
			`SELECT cert_pem FROM mtls_cas WHERE id = ? AND status = 'active'`,
			mtlsCAID).Scan(&caPEM); err != nil || caPEM == "" {
			return 0, ErrMTLSCAUnusable
		}
	}

	placement, err := planCreatePlacement(ctx, db, nodeGroupID, ownerClient, in.ViaWGPeerID)
	if err != nil {
		return 0, err
	}

	// A selected peer is already authorized for this owner. Its address can
	// differ on every HA node, so only check independently dialed targets.
	lookup := newBuildLookup()
	var target string
	if in.Kind != "redirect" {
		target = backendIP
		if in.External {
			target = externalHost
		} else if SamePeerAddress(backendIP, placement.tunnelPeerIP) ||
			(in.ViaWGPeerID > 0 && in.BackendResolveNodeSide && !tunnelAddr(backendIP).IsValid()) ||
			tunnelBackendDial(false, in.BackendResolveNodeSide, backendIP, placement.tunnelPeerIP) != backendIP {
			target = ""
		}
		if !in.External {
			host := tunnelBackendDial(false, in.BackendResolveNodeSide, backendIP, placement.tunnelPeerIP)
			if err := checkBackendPort(ctx, infra, host, in.UpstreamPort, in.BackendResolveNodeSide, in.ViaWGPeerID > 0, lookup); err != nil {
				return 0, err
			}
		}
		if target != "" {
			// This creates a route without changing any sibling's backend.
			err := checkServiceBackend(ctx, db, 0, nodeGroupID, ownerClient, target, lookup)
			if err != nil && (!in.BackendResolveNodeSide || !errors.Is(err, streamguard.ErrUnresolved)) {
				return 0, err
			}
		}
	}

	// Insert + increment counter in a transaction.
	if tx == nil {
		tx, err = s.DB.BeginTx(ctx, nil)
		if err != nil {
			return 0, err
		}
		defer rollbackRouteWrite(tx)
	}
	if in.RequireClientCert && !LockedCAValid(ctx, tx, mtlsCAID, caPEM) {
		return 0, ErrMTLSCAUnusable
	}
	// Match deleteUser: lock the client before any service lock. Recheck
	// ownership under lock in case the service moved since placement.
	if err := lockCreateOwner(ctx, tx, ownerClient, in.ServiceID); err != nil {
		return 0, err
	}
	// Without provisioning, screening precedes the transaction. Bind the
	// write to the service state it checked, including for platform callers.
	if in.Kind != "redirect" {
		var id int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM services
			WHERE id = ? AND client_id = ? AND node_group_id = ? AND backend_ip = ?`+store.ForUpdate(),
			in.ServiceID, ownerClient, nodeGroupID, backendIP).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrServiceChanged
		}
		if err != nil {
			return 0, err
		}
	}
	if err := CheckLockedPort(ctx, tx, in.ServiceID, 0, RouteState{
		Kind: in.Kind, External: in.External, UpstreamPort: in.UpstreamPort,
	}); err != nil {
		return 0, err
	}
	if err := LockClaimHosts(ctx, tx, domain); err != nil {
		return 0, err
	}
	rid, err := s.CheckDomainQuotas(ctx, tx, in.ServiceID, ownerClient)
	if err != nil {
		return 0, err
	}
	if err := in.checkFeatures(ctx, tx, clientID, rid, nodeGroupID); err != nil {
		return 0, err
	}
	if err := checkClaimAvailable(ctx, tx, ownerClient, 0, domain, pathPrefix); err != nil {
		return 0, err
	}
	if in.Kind != "redirect" && !in.External {
		if err := checkPortQuota(ctx, tx, in.ServiceID, in.UpstreamPort); err != nil {
			return 0, err
		}
	}

	kind := in.Kind
	if kind != "redirect" {
		kind = "proxy"
	}
	var redirURL sql.NullString
	if in.RedirectURL != "" {
		redirURL = sql.NullString{String: in.RedirectURL, Valid: true}
	}
	var redirCode sql.NullInt32
	if in.RedirectCode > 0 && in.RedirectCode <= math.MaxInt32 {
		redirCode = sql.NullInt32{Int32: int32(in.RedirectCode), Valid: true}
	}
	var tagVal sql.NullString
	if t := strings.TrimSpace(in.Tag); t != "" {
		if len(t) > 64 {
			t = t[:64]
		}
		tagVal = sql.NullString{String: t, Valid: true}
	}
	scheme := in.UpstreamScheme
	if scheme != "https" {
		scheme = "http"
	}
	// External-route columns (NULL/0 for normal routes).
	var backendOverride, hostHeader, secretEnc sql.NullString
	extFlag := 0
	// Tunnel route: per-route override beats peer IP in the build COALESCE;
	// hostname backends also get the peer as DNS resolver (dynamic upstreams).
	// No override when backend equals peer IP - fan-out nodes must pick their
	// own group member's IP.
	var viaPeer, dnsResolverPeer sql.NullInt64
	if in.ViaWGPeerID > 0 && kind == "proxy" && !in.External {
		viaPeer = sql.NullInt64{Int64: in.ViaWGPeerID, Valid: true}
		if backendIP != "" && !SamePeerAddress(backendIP, placement.tunnelPeerIP) {
			backendOverride = sql.NullString{String: backendIP, Valid: true}
			if !looksLikeIP(backendIP) {
				dnsResolverPeer = viaPeer
			}
		}
	}
	if in.External {
		extFlag = 1
		backendOverride = sql.NullString{String: externalHost, Valid: true}
		hh := strings.TrimSpace(in.UpstreamHostHeader)
		if hh == "" {
			hh = externalHost
		}
		hostHeader = sql.NullString{String: hh, Valid: true}
		if encSecret != "" {
			secretEnc = sql.NullString{String: encSecret, Valid: true}
		}
	}
	// Wildcard columns (0/NULL for normal routes).
	var wildFlag int
	var wildZone sql.NullString
	if in.WildcardEnabled {
		wildFlag = 1
		wildZone = sql.NullString{String: wildcardZone, Valid: true}
	}
	// Domain-ownership gate: admin/API context (clientID==0) is trusted and lands
	// verified; self-service routes land unverified with a token the owner must
	// publish as a DNS TXT record before the route can advance or get a cert.
	verified := 0
	verifyToken := ""
	if clientID == 0 {
		verified = 1
	} else {
		verifyToken, err = newVerifyToken()
		if err != nil {
			return 0, fmt.Errorf("verify token: %w", err)
		}
	}
	// sso_strict_mode = 1: HPG-SEC-003, a new route defaults to the only SSO
	// mode that actually authenticates every request. SSO itself stays off
	// (sso_provider_url empty) until the operator sets it up via edit; this
	// only decides what they get once they do. Existing rows are untouched -
	// this is an INSERT-time default, not a migration/backfill.
	// geo_fail_closed = 1 explicitly: SQLite drops the 00170 DEFAULT change.
	res, err := tx.ExecContext(ctx,
		`INSERT INTO routes (service_id, caddy_node_id, domain, path_prefix, upstream_port, upstream_scheme,
		   ssl_enabled, websocket, force_https, http2_enabled, http3_enabled, status,
		   kind, redirect_url, redirect_code, tag,
		   backend_ip_override, upstream_external, upstream_host_header, proxy_secret_enc,
		   wildcard_enabled, wildcard_zone, group_id, custom_fields,
		   via_wg_peer_id, dns_resolver_via_wg_peer_id,
		   require_client_cert, mtls_ca_id,
		   domain_verified, verify_token, sso_strict_mode, geo_fail_closed, backend_resolve_node_side,
		   strip_path_prefix, upstream_path, expires_at,
		   lb_policy, lb_header_field, lb_cookie_name, lb_cookie_secret,
		   health_active_uri, health_active_interval, health_active_timeout, health_active_status, health_active_fails,
		   health_passive_enabled, health_passive_fail_dur, health_passive_max_fail, lb_try_duration_ms, lb_try_interval_ms)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, 'pending_dns', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, 0), NULLIF(?, ''), ?, ?, ?, NULLIF(?, 0), ?, ?, 1, 1, ?,
		   ?, NULLIF(?, ''), CASE WHEN ? > 0 THEN `+store.DateAddSecondsParam()+` END,
		   ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.ServiceID, placement.primary, domain, pathPrefix, in.UpstreamPort, scheme,
		in.SSL, in.WebSocket, in.ForceHTTPS,
		kind, redirURL, redirCode, tagVal,
		backendOverride, extFlag, hostHeader, secretEnc,
		wildFlag, wildZone, in.GroupID, in.CustomFields,
		viaPeer, dnsResolverPeer,
		in.RequireClientCert, mtlsCAID,
		verified, verifyToken, in.BackendResolveNodeSide,
		in.StripPathPrefix, upstreamPath, in.TTLSeconds, in.TTLSeconds,
		balance.LBPolicy, balance.LBHeaderField, balance.LBCookieName, cookieSecret,
		balance.HealthURI, balance.HealthInterval, balance.HealthTimeout, balance.HealthStatus, balance.HealthFails,
		balance.HealthPassive, balance.HealthFailDur, balance.HealthMaxFails, balance.LBTryDuration, balance.LBTryInterval)
	if err != nil {
		if strings.Contains(err.Error(), "Duplicate entry") || strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return 0, ErrDomainTaken
		}
		return 0, fmt.Errorf("route insert: %w", err)
	}
	routeID, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err := DetachRetiredRouteID(ctx, tx, routeID); err != nil {
		return 0, err
	}
	if in.Disabled {
		// Same tx as the insert: the route is never visible as pending_dns,
		// so neither Reconcile nor a concurrent push can publish it.
		if _, err := tx.ExecContext(ctx,
			"UPDATE routes SET status='disabled' WHERE id = ?", routeID); err != nil {
			return 0, fmt.Errorf("route disable: %w", err)
		}
	}
	assignedNodes, err := s.reserveRouteNodes(ctx, tx, routeID, domain, placement)
	if err != nil {
		return 0, err
	}
	if viaPeer.Valid {
		base, err := checkTunnelPlacement(ctx, tx, ownerClient, viaPeer.Int64, assignedNodes, newBinding)
		if err != nil {
			return 0, err
		}
		if !SamePeerAddress(base, placement.tunnelPeerIP) {
			return 0, ErrTunnelNotOnNode
		}
	}
	// Capacity fallback can select a node where the same subnet has no allocation.
	if target != "" {
		for _, node := range assignedNodes {
			owners, err := nodeTunnelOwners(ctx, tx, node)
			if err != nil {
				return 0, err
			}
			err = owners.checkHost(ctx, lookup, ownerClient, target)
			if err != nil && (!in.BackendResolveNodeSide || !errors.Is(err, streamguard.ErrUnresolved)) {
				return 0, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if in.Disabled {
		return routeID, nil // nothing to advance or fan out
	}

	// Best-effort lifecycle. Failures are recorded in the row, not returned.
	// Bound it: advanceRoute does a DNS lookup + Caddy push and must not pile
	// up holding a DB connection unbounded under burst route creation.
	go func() {
		defer recoverBg(s.Logger, "advanceRoute")
		ctx, cancel := context.WithTimeout(s.BackgroundCtx(), 45*time.Second)
		defer cancel()
		s.advanceRoute(ctx, routeID)
	}()
	// The anchor is pushed by advanceRoute.
	for _, n := range assignedNodes[1:] {
		s.schedulePush(n)
	}
	return routeID, nil
}

// CheckNewHostBackendTx screens a new service before it consumes quota. Only
// the selected peer's own address can stand for a different IP on each node.
func CheckNewHostBackendTx(ctx context.Context, tx *sql.Tx, groupID, clientID, peerID int64, host string, nodeSide bool) error {
	if peerID > 0 {
		p, err := planCreatePlacement(ctx, tx, groupID, clientID, peerID)
		if err != nil {
			return err
		}
		if SamePeerAddress(host, p.tunnelPeerIP) || (nodeSide && !tunnelAddr(host).IsValid()) {
			return nil
		}
	}
	return CheckServiceBackend(ctx, tx, 0, groupID, clientID, host)
}

// planCreatePlacement rechecks ownership on every selected node, including
// fan-out members. Provisioning must use the transaction's connection.
func planCreatePlacement(ctx context.Context, db placementQueries, groupID, clientID, peerID int64) (routePlacement, error) {
	p, err := planPlacement(ctx, db, groupID, clientID, peerID)
	if err != nil || peerID <= 0 {
		return p, err
	}
	if pool, ok := db.(*sql.DB); ok {
		p.tunnelPeerIP, err = checkTunnelPlacement(ctx, pool, clientID, peerID, p.nodes, newBinding)
		return p, err
	}
	// A foreign peer with the same group ID cannot supply a missing member.
	// Include revoked allocations in the conflict check until released.
	rows, err := db.QueryContext(ctx, `
		SELECT p_use.node_id, p_use.assigned_ip, other.assigned_ip
		  FROM customer_wg_peer p_base
		  JOIN customer_wg_peer p_use ON p_use.client_id = p_base.client_id
		   AND p_use.status <> 'revoked'
		   AND (p_use.id = p_base.id OR p_use.peer_group_id = p_base.peer_group_id)
		  LEFT JOIN customer_wg_peer other ON other.node_id = p_use.node_id
		   AND other.client_id <> p_use.client_id
		 WHERE p_base.id = ? AND (p_base.client_id = ? OR ? IN (`+OperatorClientsSQL+`)) AND p_base.status <> 'revoked'
		   AND p_base.assigned_ip = ?`, peerID, clientID, clientID, p.tunnelPeerIP)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	covered := make(map[int64]bool, len(p.nodes))
	for _, id := range p.nodes {
		covered[id] = false
	}
	for rows.Next() {
		var nodeID int64
		var local string
		var other sql.NullString
		if err := rows.Scan(&nodeID, &local, &other); err != nil {
			return p, err
		}
		if _, placed := covered[nodeID]; !placed {
			continue
		}
		if !tunnelAddr(local).IsValid() {
			return p, ErrTunnelNotOnNode
		}
		if SamePeerAddress(local, other.String) {
			return p, ErrForeignTunnel
		}
		covered[nodeID] = true
	}
	if err := rows.Err(); err != nil {
		return p, err
	}
	for _, ok := range covered {
		if !ok {
			return p, ErrTunnelNotOnNode
		}
	}
	return p, nil
}

// reserveRouteNodes claims capacity and records assignments in the insert
// transaction. The first returned node is the final anchor.
func (s *Service) reserveRouteNodes(ctx context.Context, tx *sql.Tx, routeID int64, domain string, p routePlacement) ([]int64, error) {
	nodeID := p.primary
	// Claim the slot conditionally, in the same transaction as the insert.
	// Placement read current_routes < max_routes outside any lock, so two
	// concurrent creates could both see the same last free slot and both bump
	// the counter past max_routes. The WHERE clause makes the claim atomic:
	// exactly one of them updates a row, the other is told to retry.
	claim, err := tx.ExecContext(ctx,
		"UPDATE caddy_nodes SET current_routes = current_routes + 1 WHERE id = ? AND is_enabled = 1 AND is_draining = 0 AND current_routes < max_routes",
		nodeID)
	if err != nil {
		return nil, fmt.Errorf("node counter bump: %w", err)
	}
	if n, err := claim.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		// Single-mode placement can simply move to another node with room.
		// Not attempted for a tunnel route (the peer was validated against the
		// originally placed node) or for fan-out modes (the peer set was chosen
		// as a whole), where the caller retries instead.
		alt, ok := int64(0), false
		if p.mode == "single" && p.peerID == 0 {
			alt, ok = claimNodeWithCapacity(ctx, tx, p.groupID, nodeID)
		}
		if !ok {
			return nil, ErrNodeAtCapacity
		}
		if _, err := tx.ExecContext(ctx,
			"UPDATE routes SET caddy_node_id = ? WHERE id = ?", alt, routeID); err != nil {
			return nil, fmt.Errorf("re-place route: %w", err)
		}
		s.Logger.Warn("primary node filled up between placement and claim; re-placed",
			"route_id", routeID, "domain", domain, "from_node", nodeID, "to_node", alt)
		nodeID = alt
	}
	// Fan-out modes: record every target node in the assignments join table.
	// active_active deploys to all peers; failover deploys to primary + one
	// warm standby so the standby has the route ready when it's promoted.
	// assignedNodes is the set whose slots we actually hold, which is what the
	// post-commit pushes must target: a peer skipped for capacity has no
	// assignment row, so pushing to it would be a no-op round trip.
	assignedNodes := []int64{nodeID}
	if p.mode != "single" && len(p.nodes) > 1 {
		for _, n := range p.nodes {
			if n != nodeID {
				// Same atomic claim as the primary. A peer that filled up since
				// placement is skipped rather than oversubscribed: the route
				// still lands on the peers that had room, and the assignment is
				// only recorded for nodes whose slot we actually hold.
				peerClaim, err := tx.ExecContext(ctx,
					"UPDATE caddy_nodes SET current_routes = current_routes + 1 WHERE id = ? AND is_enabled = 1 AND is_draining = 0 AND current_routes < max_routes",
					n)
				if err != nil {
					return nil, fmt.Errorf("peer counter bump: %w", err)
				}
				if got, err := peerClaim.RowsAffected(); err != nil {
					return nil, err
				} else if got == 0 {
					s.Logger.Warn("fan-out peer at capacity, skipped",
						"route_id", routeID, "node_id", n, "domain", domain)
					continue
				}
			}
			if _, err := tx.ExecContext(ctx, //nolint:gosec // Fixed dialect insert prefix.
				store.InsertOrIgnore()+" INTO route_node_assignments (route_id, node_id) VALUES (?, ?)",
				routeID, n); err != nil {
				return nil, fmt.Errorf("fan-out assign: %w", err)
			}
			if n != nodeID {
				assignedNodes = append(assignedNodes, n)
			}
		}
	}
	if err := s.markPushPending(ctx, tx, assignedNodes...); err != nil {
		return nil, fmt.Errorf("push marker: %w", err)
	}
	return assignedNodes, nil
}

// VerifyDNS re-runs the DNS check for an existing route and re-pushes
// to Caddy if it transitions to dns_ok.
func (s *Service) VerifyDNS(ctx context.Context, clientID, routeID int64) error {
	_, err := s.VerifyDNSWithResult(ctx, clientID, routeID)
	return err
}

// VerifyDNSWithResult reports whether this attempt established ownership.
// VerifyDomainToken already advances a newly verified route.
func (s *Service) VerifyDNSWithResult(ctx context.Context, clientID, routeID int64) (bool, error) {
	_, _, err := s.VerifyDomainToken(ctx, clientID, routeID)
	if errors.Is(err, ErrAlreadyVerified) {
		s.advanceRoute(ctx, routeID)
		return false, nil
	}
	return err == nil, err
}

// txtContains is the DNS TXT proof lookup. Var so tests can stub DNS.
var txtContains = dns.TXTContains

// dnsCheck is the address check; var so tests can stub DNS.
var dnsCheck = dns.Check

// ErrAlreadyVerified: the route's domain is already proven; nothing to do.
var ErrAlreadyVerified = errors.New("domain already verified")

// ErrVerifyTokenMissing: TXT record at _hpg-verify.<domain> did not contain the
// route's token (owner hasn't published it yet, or it's wrong).
var ErrVerifyTokenMissing = errors.New("verification TXT record not found")

// VerifyDomainToken proves the caller controls the route's domain by looking up
// a DNS TXT record at _hpg-verify.<domain> and matching it against the route's
// verify_token. Only a committed proof retires competing claims.
func (s *Service) VerifyDomainToken(ctx context.Context, clientID, routeID int64) (token, recordName string, err error) {
	var (
		ownerClient int64
		domain      string
		pathPrefix  sql.NullString
		verified    int
		tok         sql.NullString
		aliases     sql.NullString
	)
	if err = s.DB.QueryRowContext(ctx,
		`SELECT sv.client_id, r.domain, r.path_prefix, r.domain_verified, r.verify_token,
		        COALESCE(r.aliases,'')
		 FROM routes r JOIN services sv ON sv.id = r.service_id WHERE r.id = ?`,
		routeID,
	).Scan(&ownerClient, &domain, &pathPrefix, &verified, &tok, &aliases); err != nil {
		return "", "", err
	}
	if clientID != 0 && ownerClient != clientID {
		return "", "", ErrServiceNotYours
	}
	token = tok.String
	recordName = "_hpg-verify." + domain
	// Aliases are proven independently of the primary domain, so sweep them on
	// every attempt - including one on an already-verified route.
	s.verifyAliases(ctx, routeID, aliases.String, token)
	if verified == 1 {
		return token, recordName, ErrAlreadyVerified
	}
	if token == "" {
		// Concurrent retries must publish the same challenge.
		fresh, err := newVerifyToken()
		if err != nil {
			return "", recordName, err
		}
		if _, err := s.DB.ExecContext(ctx,
			`UPDATE routes SET verify_token = ?
			  WHERE id = ? AND domain = ? AND COALESCE(path_prefix,'') = ?
			    AND service_id IN (SELECT id FROM services WHERE client_id = ?)
			    AND domain_verified = 0 AND COALESCE(verify_token,'') = ''`,
			fresh, routeID, domain, pathPrefix.String, ownerClient); err != nil {
			return "", recordName, err
		}
		if err := s.DB.QueryRowContext(ctx,
			`SELECT r.verify_token FROM routes r JOIN services s ON s.id = r.service_id
			  WHERE r.id = ? AND r.domain = ? AND COALESCE(r.path_prefix,'') = ?
			    AND s.client_id = ? AND r.domain_verified = 0`,
			routeID, domain, pathPrefix.String, ownerClient).Scan(&token); err != nil {
			return "", recordName, err
		}
		return token, recordName, ErrVerifyTokenMissing
	}
	if !txtContains(ctx, recordName, token) {
		return token, recordName, ErrVerifyTokenMissing
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return token, recordName, err
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, rollbackErr)
		}
	}()
	lockedAliases := splitHostList(aliases.String)
	if err := CheckRouteClaim(ctx, tx, ownerClient, routeID, domain, pathPrefix.String, lockedAliases...); err != nil {
		return token, recordName, err
	}

	// Recheck the proof identity and any aliases that would start serving with it.
	var proven string
	err = tx.QueryRowContext(ctx, //nolint:gosec // Fixed dialect clause.
		`SELECT r.domain_verified, COALESCE(r.aliases_verified,'')
		   FROM routes r WHERE r.id = ? AND r.service_id IN (SELECT id FROM services WHERE client_id = ?)
		    AND r.domain = ? AND HEX(COALESCE(r.path_prefix,'')) = HEX(?) AND r.verify_token = ?`+store.ForUpdate(),
		routeID, ownerClient, domain, pathPrefix.String, token).Scan(&verified, &proven)
	if errors.Is(err, sql.ErrNoRows) {
		return token, recordName, ErrVerifyTokenMissing
	}
	if err != nil {
		return token, recordName, err
	}
	if verified == 1 {
		return token, recordName, ErrAlreadyVerified
	}
	for _, alias := range splitHostList(proven) {
		if !slices.Contains(lockedAliases, alias) {
			// A concurrent edit added an alias outside this transaction's locks.
			return token, recordName, ErrVerifyTokenMissing
		}
		held, err := HostHeldByOtherTenant(ctx, tx, ownerClient, alias)
		if err != nil {
			return token, recordName, err
		}
		if held {
			return token, recordName, ErrDomainTaken
		}
	}

	retired, err := retireClaims(ctx, tx, routeID, domain, pathPrefix.String)
	if err != nil {
		return token, recordName, err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE routes SET domain_verified = 1, telemetry_since = NOW(), last_error = NULL, updated_at = NOW()
		  WHERE id = ? AND domain = ? AND COALESCE(path_prefix,'') = ?
		    AND verify_token = ? AND domain_verified = 0`,
		routeID, domain, pathPrefix.String, token)
	if err != nil {
		return token, recordName, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return token, recordName, err
	} else if n != 1 {
		return token, recordName, ErrVerifyTokenMissing
	}
	if err := tx.Commit(); err != nil {
		return token, recordName, err
	}
	for id, nodes := range retired {
		s.Logger.Warn("retired pending route after proof", "evicted_id", id, "domain", domain, "winner_id", routeID)
		s.removeFromNodes(id, nodes)
	}
	s.advanceRoute(ctx, routeID)
	return token, recordName, nil
}

// CheckRouteClaim locks the whole matcher before checking the primary.
// Callers check aliases under those locks according to their approval policy.
func CheckRouteClaim(ctx context.Context, tx *sql.Tx, ownerClient, routeID int64, domain, path string, aliases ...string) error {
	if err := LockClaimHosts(ctx, tx, append(aliases, domain)...); err != nil {
		return err
	}
	return checkClaimAvailable(ctx, tx, ownerClient, routeID, domain, path)
}

// LockClaimHosts serializes claims across replicas, even for alias-only names.
// Take the whole set before the first snapshot read. Sorted 16-bit buckets
// bound storage without retaining hostnames. Collisions only serialize more work.
func LockClaimHosts(ctx context.Context, tx *sql.Tx, hosts ...string) error {
	buckets := make([]uint32, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		buckets = append(buckets, crc32.ChecksumIEEE([]byte(host))%65536)
	}
	slices.Sort(buckets)
	// A duplicate-key update takes an exclusive InnoDB lock until commit.
	// SQLite serializes writers at the first insert.
	q := "INSERT INTO route_claim_locks (bucket) VALUES (?) ON DUPLICATE KEY UPDATE bucket=bucket"
	if store.Driver() == "sqlite3" {
		q = "INSERT OR IGNORE INTO route_claim_locks (bucket) VALUES (?)"
	}
	for _, bucket := range slices.Compact(buckets) {
		if _, err := tx.ExecContext(ctx, q, bucket); err != nil {
			return err
		}
	}
	return nil
}

func checkClaimAvailable(ctx context.Context, tx *sql.Tx, ownerClient, routeID int64, domain, path string) error {
	var count int
	held, err := HostHeldByOtherTenant(ctx, tx, ownerClient, domain)
	if err != nil {
		return err
	}
	if held {
		return ErrDomainTaken
	}
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM routes WHERE domain = ? AND COALESCE(path_prefix,'') = ?
		    AND domain_verified = 1 AND id <> ?`, domain, path, routeID).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return ErrDomainTaken
	}
	return nil
}

// The caller holds the host lock until both slot releases and proof commit.
func retireClaims(ctx context.Context, tx *sql.Tx, winner int64, domain, path string) (map[int64][]int64, error) {
	// A pending route may have moved to another host since the first read.
	// Match the locked winner's path byte-for-byte. MySQL's default route
	// collation treats distinct paths such as /cafe and /café as equal.
	const competitors = `SELECT id FROM routes WHERE domain = ? AND HEX(COALESCE(path_prefix,'')) = HEX(?)
		    AND id <> ? AND domain_verified = 0 ORDER BY id`
	q := competitors
	if store.ForUpdate() != "" {
		q = competitors + " FOR UPDATE"
	}
	rows, err := tx.QueryContext(ctx, q, domain, path, winner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	retired := make(map[int64][]int64, len(ids))
	slots := make(nodeReleases)
	for _, id := range ids {
		nodes, err := evictUnverifiedRoute(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		if nodes == nil {
			return nil, sql.ErrNoRows
		}
		retired[id] = nodes
		slots.add(nodes)
	}
	if _, err := slots.apply(ctx, tx); err != nil {
		return nil, err
	}
	return retired, nil
}

// HostHeldByOtherTenant reports whether a verified route of a tenant other than
// ownerClient serves host, as its primary domain or as a proven alias. Every
// path that marks a hostname as served (create, alias proof, legacy alias
// approval) refuses it then, so two tenants never share a served hostname.
func HostHeldByOtherTenant(ctx context.Context, q quota.Querier, ownerClient int64, host string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM routes r JOIN services s ON s.id = r.service_id
		  WHERE r.status <> 'deleted' AND r.domain_verified = 1 AND s.client_id <> ?
		    AND (r.domain = ? OR FIND_IN_SET(?, REPLACE(COALESCE(r.aliases_verified,''), ' ', '')) > 0)`,
		ownerClient, host, host).Scan(&n)
	return n > 0, err
}

// verifyAliases proves each alias with the same TXT nonce at _hpg-verify.<alias>
// and records the proven subset in routes.aliases_verified. An alias that is not
// proven is never emitted as a host matcher and never gets a certificate, so an
// operator cannot bolt a victim hostname onto a route they already own.
// Returns the proven subset after the sweep.
func (s *Service) verifyAliases(ctx context.Context, routeID int64, aliases, token string) []string {
	list := splitHostList(aliases)
	if token == "" || len(list) == 0 {
		return nil
	}
	var prev sql.NullString
	var owner int64
	if err := s.DB.QueryRowContext(ctx,
		`SELECT COALESCE(r.aliases_verified,''), sv.client_id
		   FROM routes r JOIN services sv ON sv.id = r.service_id WHERE r.id = ?`, routeID).Scan(&prev, &owner); err != nil {
		return nil
	}
	proven := map[string]bool{}
	for _, a := range splitHostList(prev.String) {
		proven[a] = true
	}
	out := []string{}
	changed := false
	for _, a := range list {
		if isWildcardHost(a) {
			// Never TXT-provable; keep a platform admin's approval as is.
			if proven[a] {
				out = append(out, a)
			}
			continue
		}
		if !proven[a] {
			// A hostname another tenant already serves stays unproven: a TXT
			// record alone must not put it on a second tenant's route.
			if held, err := HostHeldByOtherTenant(ctx, s.DB, owner, a); err != nil || held {
				continue
			}
			if !aliasTXTContains(ctx, "_hpg-verify."+a, token) {
				continue
			}
			changed = true
		}
		out = append(out, a)
	}
	// Also collapses a stale entry for a removed alias.
	previous := strings.Join(splitHostList(prev.String), ",")
	if !changed && strings.Join(out, ",") == previous {
		return out
	}
	// DNS can take seconds. Another tenant may have acquired a primary or
	// alias in that interval, so decide under the same locks as primary proof.
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		s.Logger.Warn("alias verification: begin", "route_id", routeID, "err", err)
		return nil
	}
	defer func() { _ = tx.Rollback() }()
	if err := LockClaimHosts(ctx, tx, out...); err != nil {
		s.Logger.Warn("alias verification: lock", "route_id", routeID, "err", err)
		return nil
	}
	keep := out[:0]
	for _, a := range out {
		if !proven[a] {
			held, err := HostHeldByOtherTenant(ctx, tx, owner, a)
			if err != nil {
				s.Logger.Warn("alias verification: ownership", "route_id", routeID, "err", err)
				return nil
			}
			if held {
				continue
			}
		}
		keep = append(keep, a)
	}
	joined := strings.Join(keep, ",")
	if joined == previous {
		return keep
	}
	// A sweep cannot undo a concurrent edit, token rotation or approval.
	res, err := tx.ExecContext(ctx,
		`UPDATE routes SET aliases_verified = ?
		  WHERE id = ? AND COALESCE(aliases,'') = ? AND verify_token = ?
		    AND COALESCE(aliases_verified,'') = ?
		    AND service_id IN (SELECT id FROM services WHERE client_id = ?)`,
		joined, routeID, aliases, token, prev.String, owner)
	if err != nil {
		s.Logger.Warn("alias verification: persist", "route_id", routeID, "err", err)
		return nil
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil
	}
	if err := tx.Commit(); err != nil {
		s.Logger.Warn("alias verification: commit", "route_id", routeID, "err", err)
		return nil
	}
	s.SchedulePushForRoute(ctx, routeID)
	return keep
}

// RecheckPendingAliases re-runs the TXT proof for every route that still has
// unproven aliases. Migration 00138 dropped the 00136 backfill, so an owner
// whose _hpg-verify record is already published recovers here with no manual
// step; a legacy claim that fully re-proves is closed out automatically.
func (s *Service) RecheckPendingAliases(ctx context.Context) {
	if s.DB == nil {
		return
	}
	type pending struct {
		id             int64
		aliases, token string
	}
	// Keyset-page the whole table: a fixed LIMIT let fully verified (or never
	// provable) low-id routes starve every route behind them.
	var lastID int64
	for {
		rows, err := s.DB.QueryContext(ctx,
			`SELECT id, COALESCE(aliases,''), COALESCE(aliases_verified,''), COALESCE(verify_token,'')
			   FROM routes
			  WHERE aliases IS NOT NULL AND aliases <> '' AND status <> 'disabled' AND id > ?
			  ORDER BY id ASC LIMIT ?`, lastID, aliasRecheckBatch)
		if err != nil {
			s.Logger.Warn("alias recheck: list", "err", err)
			return
		}
		var todo []pending
		n := 0
		for rows.Next() {
			n++
			var p pending
			var verified string
			if rows.Scan(&p.id, &p.aliases, &verified, &p.token) != nil {
				continue
			}
			lastID = p.id
			if p.token == "" || len(unprovenHosts(p.aliases, verified)) == 0 {
				continue
			}
			todo = append(todo, p)
		}
		rows.Close()
		for _, p := range todo {
			if ctx.Err() != nil {
				return
			}
			proven := s.verifyAliases(ctx, p.id, p.aliases, p.token)
			if len(unprovenHosts(p.aliases, strings.Join(proven, ","))) > 0 {
				continue
			}
			_, _ = s.DB.ExecContext(ctx,
				`UPDATE route_alias_legacy_claims SET status='proven', resolved_at=NOW()
				  WHERE route_id = ? AND status = 'pending'`, p.id)
		}
		if n < aliasRecheckBatch {
			return
		}
	}
}

// aliasTXTContains is the alias-proof lookup; a var so tests skip real DNS.
var aliasTXTContains = dns.TXTContains

// aliasRecheckBatch is the page size for RecheckPendingAliases; a var so tests
// can exercise paging without seeding hundreds of routes.
var aliasRecheckBatch = 500

// unprovenHosts returns the entries of aliases that are absent from verified.
func unprovenHosts(aliases, verified string) []string {
	ok := map[string]bool{}
	for _, v := range splitHostList(verified) {
		ok[v] = true
	}
	out := []string{}
	for _, a := range splitHostList(aliases) {
		if !ok[a] && !isWildcardHost(a) {
			out = append(out, a)
		}
	}
	return out
}

func lockCreateOwner(ctx context.Context, tx *sql.Tx, clientID, serviceID int64) error {
	var locked int64
	//nolint:gosec // ForUpdate adds only the driver's fixed lock clause.
	if err := tx.QueryRowContext(ctx, "SELECT id FROM clients WHERE id = ?"+store.ForUpdate(), clientID).Scan(&locked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrServiceNotYours
		}
		return fmt.Errorf("lock client: %w", err)
	}
	//nolint:gosec // ForUpdate adds only the driver's fixed lock clause.
	err := tx.QueryRowContext(ctx, "SELECT id FROM services WHERE id = ? AND client_id = ?"+store.ForUpdate(), serviceID, clientID).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrServiceNotYours
	}
	return err
}

// Delete removes the route, decrements the node counter, and rebuilds the
// node config so Caddy stops serving the domain.
func (s *Service) Delete(ctx context.Context, clientID, routeID int64) error {
	return s.deleteRoute(ctx, clientID, routeID, nil)
}

func (s *Service) deleteRoute(ctx context.Context, clientID, routeID int64, expiredBinding *string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if expiredBinding != nil {
		// The route may have been renewed or its ID reused since the sweep.
		var id int64
		//nolint:gosec // Now and ForUpdate add only fixed dialect expressions.
		err := tx.QueryRowContext(ctx,
			"SELECT id FROM routes WHERE id = ? AND route_binding = ? AND expires_at <= "+store.Now()+store.ForUpdate(),
			routeID, *expiredBinding).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	allNodes, err := routeNodes(ctx, tx, clientID, routeID)
	if err != nil {
		return err
	}
	if err := deleteRouteTx(ctx, tx, routeID, allNodes); err != nil {
		return err
	}
	slots := make(nodeReleases)
	slots.add(allNodes)
	if _, err := slots.apply(ctx, tx); err != nil {
		return err
	}
	if err := s.markPushPending(ctx, tx, allNodes...); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.removeFromNodes(routeID, allNodes)
	return nil
}

// routeNodes returns the primary node first, then every fan-out peer holding
// a copy of the route, after the ownership check (clientID 0 skips it).
func routeNodes(ctx context.Context, tx *sql.Tx, clientID, routeID int64) ([]int64, error) {
	var ownerClient, nodeID int64
	//nolint:gosec // ForUpdate adds only the driver's fixed lock clause.
	if err := tx.QueryRowContext(ctx,
		`SELECT sv.client_id, r.caddy_node_id FROM routes r
		 JOIN services sv ON sv.id = r.service_id WHERE r.id = ?`+store.ForUpdate(),
		routeID,
	).Scan(&ownerClient, &nodeID); err != nil {
		return nil, err
	}
	if clientID != 0 && ownerClient != clientID {
		return nil, ErrServiceNotYours
	}
	fan, err := lockedIDs(ctx, tx,
		"SELECT node_id FROM route_node_assignments WHERE route_id = ? AND node_id <> ?", routeID, nodeID)
	if err != nil {
		return nil, err
	}
	return append([]int64{nodeID}, fan...), nil
}

// The caller releases slots and marks pushes once for the whole transaction.
func deleteRouteTx(ctx context.Context, tx *sql.Tx, routeID int64, allNodes []int64) error {
	res, err := tx.ExecContext(ctx, "DELETE FROM routes WHERE id = ?", routeID)
	if err != nil {
		return err
	}
	// A concurrent delete got there first and already released the counters.
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	if err := detachDeletedRoute(ctx, tx, routeID); err != nil {
		return err
	}
	if len(allNodes) > 1 {
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM route_node_assignments WHERE route_id = ?", routeID); err != nil {
			return err
		}
	}
	return nil
}

// Each route contributes one slot per distinct node. A stream-only node
// needs a push but releases zero slots.
type nodeReleases map[int64]int

func (counts nodeReleases) add(nodes []int64) {
	for _, id := range nodes {
		counts[id]++
	}
}

// Lock counters in the same order even when clients use nodes in reverse.
func (counts nodeReleases) apply(ctx context.Context, tx *sql.Tx) ([]int64, error) {
	ids := slices.Sorted(maps.Keys(counts))
	for _, id := range ids {
		if counts[id] == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			"UPDATE caddy_nodes SET current_routes = GREATEST(current_routes - ?, 0) WHERE id = ?", counts[id], id); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// Credentials, alias claims and certificate links belong to the deleted route only.
func detachDeletedRoute(ctx context.Context, tx *sql.Tx, routeID int64) error {
	for _, q := range []string{
		"UPDATE waf_events SET route_id = NULL WHERE route_id = ?",
		"DELETE FROM route_basic_auth_users WHERE route_id = ?",
		"DELETE FROM route_alias_legacy_claims WHERE route_id = ?",
		"UPDATE manual_certs SET route_id = NULL WHERE route_id = ?",
	} {
		if _, err := tx.ExecContext(ctx, q, routeID); err != nil {
			return err
		}
	}
	return nil
}

// removeFromNodes pushes the removal of a deleted route to every node it was on.
func (s *Service) removeFromNodes(routeID int64, allNodes []int64) {
	go func() {
		defer recoverBg(s.Logger, "pushRouteIncremental.remove")
		ctx, cancel := context.WithTimeout(s.BackgroundCtx(), 30*time.Second)
		defer cancel()
		// Row is already deleted: remove the route from every node it was on.
		for _, nid := range allNodes {
			_ = s.pushRouteIncremental(ctx, nid, routeID, routeRemove)
		}
	}()
}

// fanOutNodes returns node IDs in route_node_assignments for routeID,
// excluding the primary node (already tracked via caddy_node_id).
func (s *Service) fanOutNodes(ctx context.Context, routeID, primaryNodeID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx,
		"SELECT node_id FROM route_node_assignments WHERE route_id = ? AND node_id != ?",
		routeID, primaryNodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// The caller needs every placement to release slots across all claims in lock order.
func evictUnverifiedRoute(ctx context.Context, tx *sql.Tx, routeID int64) ([]int64, error) {
	var anchor sql.NullInt64
	if err := tx.QueryRowContext(ctx,
		"SELECT caddy_node_id FROM routes WHERE id = ? AND domain_verified = 0"+store.ForUpdate(), routeID).Scan(&anchor); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	nodes, err := lockedIDs(ctx, tx,
		"SELECT node_id FROM route_node_assignments WHERE route_id = ? AND node_id <> ?", routeID, anchor.Int64)
	if err != nil {
		return nil, err
	}
	if anchor.Int64 != 0 {
		nodes = append([]int64{anchor.Int64}, nodes...)
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM routes WHERE id = ? AND domain_verified = 0", routeID)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, nil
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM route_node_assignments WHERE route_id = ?", routeID); err != nil {
		return nil, err
	}
	if err := detachDeletedRoute(ctx, tx, routeID); err != nil {
		return nil, err
	}
	if nodes == nil {
		nodes = []int64{}
	}
	return nodes, nil
}

// PushFailedMessage keeps node admin addresses out of tenant-visible errors.
// The detailed /load failure stays in the logs and caddy_nodes.config_apply_error.
const PushFailedMessage = "configuration push failed"

// advanceRoute: DNS check → status update → push if eligible.
func (s *Service) advanceRoute(ctx context.Context, routeID int64) {
	var (
		nodeID       int64
		domain       string
		nodeHostname sql.NullString
		nodeIP       sql.NullString
		verified     int
		status       string
	)
	if err := s.DB.QueryRowContext(ctx,
		`SELECT r.caddy_node_id, r.domain, n.public_hostname, n.public_ip, r.domain_verified, r.status
		 FROM routes r JOIN caddy_nodes n ON n.id = r.caddy_node_id WHERE r.id = ?`,
		routeID,
	).Scan(&nodeID, &domain, &nodeHostname, &nodeIP, &verified, &status); err != nil {
		s.Logger.Error("advance: route lookup", "id", routeID, "err", err)
		return
	}
	// A disabled route stays disabled until an operator re-enables it (which
	// resets it to pending_dns). Owner-triggered re-checks and Reconcile must
	// not walk it back into a serving status. Every write below also carries
	// "status <> 'disabled'" so a disable landing mid-advance is not undone.
	if status == "disabled" {
		return
	}

	// Service gate: a suspended/terminated service must not have its routes
	// walked back into a serving status by Reconcile or a late create. Fails
	// closed - a lookup error holds the route rather than advancing it.
	serving, err := s.serviceServing(ctx, routeID)
	if err != nil {
		s.Logger.Warn("advance: service lookup", "id", routeID, "err", err)
		return
	}
	if !serving {
		_, _ = s.DB.ExecContext(ctx,
			`UPDATE routes SET status='disabled', disabled_reason=?, updated_at=NOW()
			  WHERE id=? AND status <> 'disabled'
			    AND EXISTS (SELECT 1 FROM services WHERE id=routes.service_id AND status <> 'active')`, DisabledByServiceSuspend, routeID)
		return
	}

	// Domain-ownership gate: an unverified route must not advance past pending_dns
	// (no serving, no cert). Pin it to pending_dns so Reconcile keeps retrying and
	// the owner sees the "verify domain" state until the TXT proof clears it.
	if verified == 0 {
		_, _ = s.DB.ExecContext(ctx,
			"UPDATE routes SET status='pending_dns', dns_proxied=0, last_error='domain ownership not verified', updated_at=NOW() WHERE id=? AND status <> 'disabled'",
			routeID)
		s.Logger.Info("route: domain unverified, holding", "id", routeID, "domain", domain)
		return
	}

	// Behind Cloudflare the addresses can never match the node. Ownership is
	// already proven above, so that alone lets the route go live.
	err = dnsCheck(ctx, domain, nodeHostname.String, nodeIP.String)
	proxied := errors.Is(err, dns.ErrProxied)
	// An unreviewed legacy claim was never proven: direct DNS was its only check.
	if proxied && status != "active" && s.legacyClaimUnproven(ctx, routeID) {
		proxied, err = false, errLegacyClaimReview
	}
	if err != nil && !proxied {
		_, _ = s.DB.ExecContext(ctx,
			"UPDATE routes SET status='pending_dns', dns_proxied=0, last_error=?, dns_checked_at=NOW(), updated_at=NOW() WHERE id=? AND status <> 'disabled'",
			truncErr(err), routeID)
		s.Logger.Info("route: dns pending", "id", routeID, "domain", domain, "err", err)
		// Push anyway: Caddy serves HTTP-01 challenge on :80 once DNS catches up.
		// For initial MVP we wait for DNS to be correct before pushing.
		return
	}
	_, _ = s.DB.ExecContext(ctx,
		"UPDATE routes SET status='dns_ok', dns_proxied=?, last_error=NULL, dns_checked_at=NOW(), updated_at=NOW() WHERE id=? AND status <> 'disabled'", proxied, routeID)

	// Incremental single-route push (covers Create-primary, VerifyDNS, Reconcile,
	// which all funnel through advanceRoute); falls back to full /load on error.
	if err := s.pushRouteIncremental(ctx, nodeID, routeID, routeUpsert); err != nil {
		if errors.Is(err, errPublishBusy) {
			// The other publisher may have built its snapshot before dns_ok.
			retry, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			if err := s.markPushPending(retry, s.DB, nodeID); err != nil {
				s.Logger.Warn("publish retry marker not written", "node_id", nodeID, "err", err)
			}
			return
		}
		if err == errWAFProbePending || errors.Is(err, errSnapshotRead) {
			// Keep dns_ok eligible for the next full push and Reconcile.
			return
		}
		res, uerr := s.DB.ExecContext(ctx,
			"UPDATE routes SET status='failed', last_error=? WHERE id=? AND status <> 'disabled'", PushFailedMessage, routeID)
		// A disable that landed meanwhile wins: no lifecycle event for it.
		if s.Webhooks != nil && rowChanged(res, uerr) {
			s.Webhooks.Emit(ctx, "route.failed", map[string]any{
				"route_id": routeID, "domain": domain, "node_id": nodeID,
				"error": truncErr(err),
			})
		}
		return
	}
	// On first activation set ssl_issued_at; on subsequent activations
	// (renewal) refresh it so the certs page shows recent activity.
	res, uerr := s.DB.ExecContext(ctx,
		`UPDATE routes
		   SET status='active', last_error=NULL,
		       ssl_issued_at = CASE WHEN ssl_enabled = 1 THEN NOW() ELSE ssl_issued_at END
		 WHERE id=? AND status <> 'disabled'`, routeID)
	// Fan-out peers (active_active/failover) got routes:0 at create time while
	// the route was still pending; re-push them now that it is active.
	if peers, perr := s.fanOutNodes(ctx, routeID, nodeID); perr == nil {
		for _, pid := range peers {
			s.schedulePush(pid)
		}
	}
	if s.Webhooks != nil && rowChanged(res, uerr) {
		s.Webhooks.Emit(ctx, "route.active", map[string]any{
			"route_id": routeID, "domain": domain, "node_id": nodeID,
		})
	}
}

var errLegacyClaimReview = errors.New("domain ownership needs operator review before it can go live behind Cloudflare")

// legacyClaimUnproven fails closed. A verify token means the claim was reset
// and can only be verified again by TXT.
func (s *Service) legacyClaimUnproven(ctx context.Context, routeID int64) bool {
	var n int
	err := s.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM route_domain_legacy_claims l JOIN routes r ON r.id = l.route_id
		  WHERE l.route_id = ? AND l.review_required = 1 AND COALESCE(r.verify_token,'') = ''`,
		routeID).Scan(&n)
	if err != nil {
		s.Logger.Warn("advance: legacy claim lookup", "id", routeID, "err", err)
		return true
	}
	return n > 0
}

// rowChanged reports whether a guarded UPDATE matched a row.
func rowChanged(res sql.Result, err error) bool {
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n > 0
}

// Reconcile picks up routes stuck in non-terminal states beyond a grace
// window and re-runs advanceRoute on them. Idempotent - if the route is
// already healthy it's a no-op. Called on a slow ticker (60s).
func (s *Service) Reconcile(ctx context.Context) {
	if s.DB == nil {
		return
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id FROM routes
		 WHERE status IN ('pending_dns','dns_ok','pending_ssl','failed')
		   AND updated_at < `+store.DateSub(1, "MINUTE")+`
		 ORDER BY updated_at ASC LIMIT 100`)
	if err != nil {
		s.Logger.Warn("reconcile: list stuck routes", "err", err)
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if len(ids) == 0 {
		return
	}
	s.Logger.Info("reconcile: retry stuck routes", "n", len(ids))
	// Bounded concurrency: advanceRoute does a DNS check + push per route;
	// running 4 at once is safe because pushRouteIncremental/pushNodeConfig take
	// the per-node lock (same-node ops serialize, cross-node parallelize).
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(reconcileWorkers)
	for _, id := range ids {
		id := id
		g.Go(func() error {
			if gctx.Err() != nil {
				return nil
			}
			s.advanceRoute(gctx, id)
			return nil
		})
	}
	_ = g.Wait()
}

// screenExternalHost resolves a wildcard-allowlisted host and refuses private
// targets. Var so tests can stub DNS.
var screenExternalHost = security.ValidateOutboundHost

var errScreenUnavailable = errors.New("destination screening unavailable")

func (s *Service) checkExternalTarget(ctx context.Context, host string, port int) error {
	if err := s.CheckExternalHost(ctx, host); err != nil {
		return err
	}
	if err := screenExternalTarget(ctx, s.DB, host, port); err != nil {
		if errors.Is(err, errScreenUnavailable) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrExternalTargetDenied, err)
	}
	return nil
}

// screenExternalTarget applies the HTTP backend deny set to an external
// origin. Var so tests can stub DNS.
var screenExternalTarget = func(ctx context.Context, db *sql.DB, host string, port int) error {
	infra, err := streamguard.LoadInfraTargets(ctx, db)
	if err != nil {
		return fmt.Errorf("%w: %v", errScreenUnavailable, err)
	}
	return infra.ScreenHTTPBackend(ctx, host, port)
}

// maxRouteTTL caps ephemeral routes; long-lived ones should not use ttl.
const maxRouteTTL = 24 * 60 * 60

// cleanRewrite validates the rewrite + ttl inputs and returns the normalized
// upstream path ("" when unset).
func cleanRewrite(in CreateInput, pathPrefix string) (string, error) {
	if in.TTLSeconds < 0 || in.TTLSeconds > maxRouteTTL {
		return "", ErrInvalidRewrite
	}
	if in.StripPathPrefix && pathPrefix == "" {
		return "", ErrInvalidRewrite
	}
	up := strings.TrimSpace(in.UpstreamPath)
	if up == "" {
		return "", nil
	}
	if !in.External || len(up) > 512 || !strings.HasPrefix(up, "/") || strings.Contains(up, "..") ||
		strings.ContainsAny(up, "{}?#\\ \t\r\n") || ScreenTenantString(up) != nil {
		return "", ErrInvalidRewrite
	}
	return up, nil
}

// DeleteExpired runs on the leader ticker and removes expired ephemeral routes.
// It uses the regular deletion path to keep node counters and Caddy pushes consistent.
func (s *Service) DeleteExpired(ctx context.Context) {
	if s.DB == nil {
		return
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, route_binding FROM routes WHERE expires_at IS NOT NULL AND expires_at <= CURRENT_TIMESTAMP LIMIT 200`)
	if err != nil {
		s.Logger.Warn("route expiry: list", "err", err)
		return
	}
	type candidate struct {
		id      int64
		binding string
	}
	var expired []candidate
	for rows.Next() {
		var c candidate
		if rows.Scan(&c.id, &c.binding) == nil {
			expired = append(expired, c)
		}
	}
	rows.Close()
	for _, c := range expired {
		if err := s.deleteRoute(ctx, 0, c.id, &c.binding); err != nil {
			s.Logger.Warn("route expiry: delete", "route_id", c.id, "err", err)
		}
	}
}

// checkPortQuota enforces the plan's max_ports: distinct upstream ports the
// service's dialing routes use. The new route's port is excluded from the count,
// so only a port the service does not use yet can hit the cap. Runs under the
// service lock CheckLockedPort took; max_ports <= 0 means unlimited.
func checkPortQuota(ctx context.Context, tx *sql.Tx, serviceID int64, port int) error {
	var maxPorts, used int
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(p.max_ports,0) FROM services s JOIN plans p ON p.id = s.plan_id WHERE s.id = ?`,
		serviceID).Scan(&maxPorts); err != nil {
		return fmt.Errorf("port quota: %w", err)
	}
	if maxPorts <= 0 {
		return nil
	}
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT upstream_port) FROM routes WHERE service_id = ? AND COALESCE(kind,'') <> 'redirect'
		    AND COALESCE(upstream_external,0) = 0 AND upstream_port <> ?`, serviceID, port).Scan(&used); err != nil {
		return fmt.Errorf("port quota: %w", err)
	}
	if used >= maxPorts {
		return ErrMaxPorts
	}
	return nil
}

// CheckDomainQuotas locks the service and its current owner before any count
// establishes a snapshot.
func (s *Service) CheckDomainQuotas(ctx context.Context, tx *sql.Tx, serviceID, clientID int64) (int64, error) {
	var maxDomains int
	var rid int64
	if err := tx.QueryRowContext(ctx, //nolint:gosec // Fixed dialect lock clause.
		`SELECT p.max_domains, COALESCE(c.reseller_id,0)
		 FROM services s JOIN plans p ON p.id=s.plan_id JOIN clients c ON c.id=s.client_id
		 WHERE s.id=? AND s.client_id=?`+store.ForUpdate(), serviceID, clientID).Scan(&maxDomains, &rid); err != nil {
		return 0, fmt.Errorf("lock subscription: %w", err)
	}
	if rid != 0 {
		var locked int64
		if err := tx.QueryRowContext(ctx, //nolint:gosec // Fixed dialect lock clause.
			"SELECT id FROM resellers WHERE id=?"+store.ForUpdate(), rid).Scan(&locked); err != nil {
			return 0, fmt.Errorf("lock reseller: %w", err)
		}
	}
	if maxDomains > 0 {
		var n int
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM routes WHERE service_id=?", serviceID).Scan(&n); err != nil {
			return 0, err
		}
		if n >= maxDomains {
			return 0, ErrMaxDomains
		}
	}
	if rid != 0 {
		q := s.Quota
		if q == nil {
			q = &quota.Service{}
		}
		if err := q.CanCreateRoute(ctx, tx, rid, serviceID); err != nil {
			return 0, err
		}
	}
	return rid, nil
}
