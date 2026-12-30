// Config build: turning route rows into the Caddy JSON one node should serve.
package routes

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/geoip"
	"github.com/host-yt/caddy-proxy-manager/internal/mtls"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

// validTunnelHostname accepts only DNS-hostname / IPv4 characters. Rejects
// schemes, IPv6 brackets/colons, and any junk so a bad tunnel_endpoint never
// reaches Caddy JSON (which would fail /load for the whole node).
func validTunnelHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

// buildOneRoute returns the built, emit-ready Route for routeID on nodeID and
// whether it is eligible to be emitted. It reuses buildRoutesForNode (then
// filters) so the emitted object is byte-identical to a full /load element -
// which keeps drift hashing consistent. ok=false means the route is in DB but
// filtered out (not active, revoked tunnel, disallowed external, undecryptable
// secret) and should therefore be absent on the node.
func (s *Service) buildOneRoute(ctx context.Context, nodeID, routeID int64) (caddyapi.Route, bool, error) {
	built, ids, err := s.buildRoutesForNode(ctx, nodeID)
	if err != nil {
		return caddyapi.Route{}, false, err
	}
	branding := s.loadErrorBranding(ctx)
	// Mirror the full /load module gating (probe OR env): the WAF/Geo/RateLimit
	// availability must use the node's probed capability, not just the env flag,
	// or an incremental push emits JSON WITHOUT the handler while a full /load
	// emits it WITH - suppressing the handler and diverging the config hash
	// (endless resync). This is why geo blocking silently dropped on nodes whose
	// module is probe-detected but GEOIP_AVAILABLE is unset.
	probedOr := func(probed sql.NullBool, global bool) bool {
		if probed.Valid {
			return probed.Bool
		}
		return global
	}
	var nHasWAF, nHasGeoIP, nHasRate, nGeoDB sql.NullBool
	_ = s.DB.QueryRowContext(ctx,
		`SELECT CASE WHEN modules_probed_at IS NOT NULL THEN has_waf        END,
		        CASE WHEN modules_probed_at IS NOT NULL THEN has_geoip      END,
		        CASE WHEN modules_probed_at IS NOT NULL THEN has_rate_limit END,
		        geoip_db_present
		   FROM caddy_nodes WHERE id = ?`, nodeID).Scan(&nHasWAF, &nHasGeoIP, &nHasRate, &nGeoDB)
	for i, id := range ids {
		if id == routeID {
			r := built[i]
			// Match what BuildNodeConfig sets per-route on a full /load so the
			// emitted JSON is identical (drift consistency).
			r.ErrorBranding = branding
			r.CacheModuleAvailable = s.CacheModuleAvailable
			r.RateLimitModuleAvailable = probedOr(nHasRate, s.RateLimitModuleAvailable)
			r.WAFModuleAvailable = probedOr(nHasWAF, s.WAFModuleAvailable)
			r.WAFFailOpen = s.loadWAFFailOpen(ctx)
			r.GeoModuleAvailable = probedOr(nHasGeoIP, s.GeoModuleAvailable) && geoip.NodeHasCountryDB(nGeoDB)
			return r, true, nil
		}
	}
	return caddyapi.Route{}, false, nil
}

// loadErrorBranding pulls the per-install branding bits used by
// Caddy-served error / maintenance pages. Empty struct on any failure
// so the renderer falls back to neutral defaults rather than panicking
// the resync.
func (s *Service) loadErrorBranding(ctx context.Context) caddyapi.ErrorBranding {
	b := caddyapi.ErrorBranding{}
	if s.DB == nil {
		return b
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	rows, err := s.DB.QueryContext(c,
		"SELECT `key`, value FROM settings WHERE `key` IN ("+
			"'branding.brand_name',"+
			"'branding.error_logo_url','branding.error_logo_link','branding.error_bg_color')")
	if err != nil {
		return b
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			continue
		}
		switch k {
		case "branding.brand_name":
			b.Brand = v
		case "branding.error_logo_url":
			b.LogoURL = v
		case "branding.error_logo_link":
			b.LogoLink = v
		case "branding.error_bg_color":
			b.BgColor = v
		}
	}
	return b
}

// geoBlockCfg is the resolved geo-block response config for a route: either the
// owning client's customisation or the panel-wide default.
type geoBlockCfg struct {
	action, redirectURL, title, message, logoURL, bgColor string
}

// loadGeoBlockDefault reads the panel-wide geo-block response default from the
// settings KV table. Used as the fallback when a client has not customised it.
func (s *Service) loadGeoBlockDefault(ctx context.Context) geoBlockCfg {
	var g geoBlockCfg
	if s.DB == nil {
		return g
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	rows, err := s.DB.QueryContext(c,
		"SELECT `key`, value FROM settings WHERE `key` IN ("+
			"'geoblock.action','geoblock.redirect_url','geoblock.title',"+
			"'geoblock.message','geoblock.logo_url','geoblock.bg_color')")
	if err != nil {
		return g
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			continue
		}
		switch k {
		case "geoblock.action":
			g.action = v
		case "geoblock.redirect_url":
			g.redirectURL = v
		case "geoblock.title":
			g.title = v
		case "geoblock.message":
			g.message = v
		case "geoblock.logo_url":
			g.logoURL = v
		case "geoblock.bg_color":
			g.bgColor = v
		}
	}
	return g
}

// loadTrustCloudflareIP reads the global cloudflare.trust_connecting_ip setting
// (default false). Same key the panel's own CloudflareIP middleware honours, so
// one toggle covers both the panel and the nodes.
func (s *Service) loadTrustCloudflareIP(ctx context.Context) bool {
	if s.DB == nil {
		return false
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var v string
	_ = s.DB.QueryRowContext(c, "SELECT value FROM settings WHERE `key` = 'cloudflare.trust_connecting_ip'").Scan(&v)
	return v == "1"
}

// loadMTLSFailOpen reads the global mtls.fail_open setting (default false = fail closed).
func (s *Service) loadMTLSFailOpen(ctx context.Context) bool {
	if s.DB == nil {
		return false
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var v string
	_ = s.DB.QueryRowContext(c, "SELECT value FROM settings WHERE `key` = 'mtls.fail_open'").Scan(&v)
	return v == "1"
}

// loadWAFFailOpen reads the global waf.fail_open setting (default false = a
// blocking-mode route on a node without Coraza is quarantined, not unfiltered).
func (s *Service) loadWAFFailOpen(ctx context.Context) bool {
	if s.DB == nil {
		return false
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var v string
	_ = s.DB.QueryRowContext(c, "SELECT value FROM settings WHERE `key` = 'waf.fail_open'").Scan(&v)
	return v == "1"
}

// resolveRandomEgressIP picks a stable IP for a route from the node's inventory.
// Uses route ID mod len(ips) so the same route always maps to the same IP across rebuilds.
func resolveRandomEgressIP(ips []string, routeID int64) string {
	if len(ips) == 0 {
		return ""
	}
	return ips[int(routeID)%len(ips)]
}

// serviceActiveSQL keeps a suspended or terminated service off the node even if
// some path left its routes in a serving status. Route status alone is not the
// authority; SuspendService is, and this is the defence in depth for it.
const serviceActiveSQL = ` AND EXISTS (SELECT 1 FROM services sv
                WHERE sv.id = r.service_id AND sv.status = 'active')`

// buildRoutesForNode collects every active/dns_ok/pending_ssl route placed on
// the given node, applies plan overrides, and returns Caddy route structs.
func (s *Service) buildRoutesForNode(ctx context.Context, nodeID int64) ([]caddyapi.Route, []int64, error) {
	built, ids, _, err := s.buildRoutesWithPinStatus(ctx, nodeID)
	return built, ids, err
}

func (s *Service) buildRoutesWithPinStatus(ctx context.Context, nodeID int64) ([]caddyapi.Route, []int64, bool, error) {
	// Fetch node's outbound IP inventory for 'random' egress mode resolution.
	var nodeOutboundIPsJSON sql.NullString
	_ = s.DB.QueryRowContext(ctx,
		`SELECT outbound_ips FROM caddy_nodes WHERE id = ?`, nodeID,
	).Scan(&nodeOutboundIPsJSON)
	var nodeOutboundIPs []string
	if nodeOutboundIPsJSON.Valid && nodeOutboundIPsJSON.String != "" {
		_ = json.Unmarshal([]byte(nodeOutboundIPsJSON.String), &nodeOutboundIPs)
	}
	// Panel-wide geo-block default + brand name, used when a client has not
	// customised its own geo-block response. Loaded once per build.
	geoDefault := s.loadGeoBlockDefault(ctx)
	geoBrand := s.loadErrorBranding(ctx).Brand
	// Operator's fail-open choice governs whether a route whose mTLS enforcement
	// cannot be emitted is served open or denied. Loaded once per build.
	mtlsFailOpen := s.loadMTLSFailOpen(ctx)
	// Suppressed WAF rules are removed from every route's ruleset (#14).
	wafSups, err := s.loadWAFSuppressions(ctx)
	if err != nil {
		return nil, nil, false, err
	}
	tunnelOwners, err := nodeTunnelOwners(ctx, s.DB, nodeID)
	if err != nil {
		return nil, nil, false, fmt.Errorf("tunnel owners: %w", err)
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT r.id, sv.client_id, r.domain, COALESCE(r.aliases,''), COALESCE(r.aliases_verified,''),
		        COALESCE(r.wildcard_enabled,0), COALESCE(r.wildcard_zone,''), r.path_prefix, r.upstream_port, r.upstream_scheme, r.upstream_skip_tls_verify,
		        r.websocket, r.force_https,
		        r.http2_enabled, r.http3_enabled, r.ssl_enabled,
		        -- Per-route backend_ip_override beats both peer IP and the
		        -- shared service backend_ip, so editing one route doesn't
		        -- change every sibling route that JOINs the same service.
		        COALESCE(NULLIF(r.backend_ip_override, ''), p_use.assigned_ip, sv.backend_ip),
		        COALESCE(p_use.assigned_ip, ''),
		        -- Owner of a client-editable backend: the npm service's own
		        -- backend_ip with no override and no tunnel picked.
		        CASE WHEN pl.kind = 'npm' AND NULLIF(r.backend_ip_override, '') IS NULL
		                  AND r.via_wg_peer_id IS NULL THEN sv.client_id END,
		        r.kind, COALESCE(r.redirect_url,''), COALESCE(r.redirect_code,0),
		        r.cache_enabled, r.cache_ttl_secs, COALESCE(r.cache_public,0), COALESCE(r.custom_headers,''),
		        r.maintenance_mode, COALESCE(r.maintenance_message,''),
		        COALESCE(r.cache_vary,''),
		        COALESCE(r.access_allow,''), COALESCE(r.access_deny,''),
		        COALESCE(r.access_block_all, 0), COALESCE(r.maintenance_allow,''),
		        COALESCE(r.custom_config,''),
		        r.via_wg_peer_id, p_use.status, COALESCE(r.backend_resolve_node_side,0),
		        COALESCE(r.basic_auth_user,''), COALESCE(r.basic_auth_bcrypt,''),
		        COALESCE(r.sso_provider_url,''), COALESCE(r.sso_copy_headers,''), COALESCE(r.sso_trusted_proxies,''),
		        COALESCE(r.sso_paths,''), COALESCE(r.sso_hosts,''),
		        COALESCE(r.sso_strict_mode,0),
		        COALESCE(sso_peer.assigned_ip, ''), r.sso_via_wg_peer_id,
	        -- Built-in portal. Protection INTENT and the grant set are separate
	        -- facts: removing the last grant must deny, not republish the route
	        -- to the public (HPG-003). The verifier re-checks membership anyway.
	        COALESCE(r.portal_protect,0),
	        EXISTS(SELECT 1 FROM route_access_grants rag JOIN access_groups ag ON ag.id=rag.group_id
	                WHERE rag.route_id=r.id AND (ag.client_id IS NULL OR ag.client_id=sv.client_id)),
	        COALESCE(r.portal_public_paths,''),
	        COALESCE(r.upstream_external, 0), COALESCE(r.upstream_host_header, ''), COALESCE(r.proxy_secret_enc, ''),
	        COALESCE(r.strip_path_prefix, 0), COALESCE(r.upstream_path, ''),
	        COALESCE(r.compress_disabled, 0),
	        COALESCE(r.lb_policy,''),
	        COALESCE(r.lb_header_field,''), COALESCE(r.lb_cookie_name,''), COALESCE(r.lb_cookie_secret,''),
	        COALESCE(r.health_active_uri,''), COALESCE(r.health_active_interval,10), COALESCE(r.health_active_timeout,5),
	        COALESCE(r.health_active_status,0), COALESCE(r.health_active_fails,3),
	        COALESCE(r.health_passive_enabled,0), COALESCE(r.health_passive_fail_dur,30), COALESCE(r.health_passive_max_fail,3),
	        COALESCE(r.lb_try_duration_ms,5000), COALESCE(r.lb_try_interval_ms,250),
	        COALESCE(r.rate_enabled,0), COALESCE(r.rate_window,''), COALESCE(r.rate_max_events,0), COALESCE(r.rate_key,''),
	        COALESCE(r.waf_enabled,0), COALESCE(r.waf_blocking,0), COALESCE(r.waf_directives,''),
	        COALESCE(r.geo_mode,'off'), COALESCE(r.geo_countries,''),
	        COALESCE(r.geo_response_code,403), COALESCE(r.geo_fail_closed,0), COALESCE(r.geo_allow_cidrs,''),
	        COALESCE(r.geo_continents,''), r.geo_block_cidrs,
	        COALESCE(r.error_override,0), COALESCE(r.error_html,''), COALESCE(r.error_logo_url,''),
	        COALESCE(r.error_brand,''), COALESCE(r.error_bg_color,''),
	        COALESCE(r.outbound_ip_mode,'default'), COALESCE(r.outbound_ip,''),
	        COALESCE(pl.allow_egress_ip, 0), COALESCE(pl.rate_limit_rpm, 0),
	        COALESCE(r.dns_resolver_ip,''), COALESCE(dns_peer.assigned_ip,''),
	        COALESCE(r.dns_address_family,'any'), r.dns_resolver_via_wg_peer_id,
	        COALESCE(r.require_client_cert,0), COALESCE(mca.cert_pem,''),
	        COALESCE(r.tls_pq_only,0),
	        COALESCE(r.dial_timeout_ms,0), COALESCE(r.response_header_timeout_ms,0),
	        COALESCE(cl.geo_block_action,''), COALESCE(cl.geo_block_redirect_url,''),
	        COALESCE(cl.geo_block_title,''), COALESCE(cl.geo_block_message,''),
	        COALESCE(cl.geo_block_logo_url,''), COALESCE(cl.geo_block_bg_color,'')
		 FROM routes r
		 JOIN services sv ON sv.id = r.service_id AND sv.status = 'active'
		 LEFT JOIN clients cl ON cl.id = sv.client_id
		 LEFT JOIN plans pl ON pl.id = sv.plan_id
		 LEFT JOIN mtls_cas mca ON mca.id = r.mtls_ca_id AND mca.status = 'active'
		 -- A tunnel peer is only usable when it belongs to the service's client
		 -- and lives on THIS node: every node allocates from the same default
		 -- subnet, so another node's peer address can be a different tenant's
		 -- peer here. HA routes use their group member on this node.
		 LEFT JOIN customer_wg_peer p_base
		   ON p_base.id = r.via_wg_peer_id AND p_base.client_id = sv.client_id
		 LEFT JOIN customer_wg_peer p_use
		   ON p_use.node_id = ? AND p_use.status <> 'revoked'
		  AND p_use.client_id = p_base.client_id
		  AND (p_use.id = p_base.id OR p_use.peer_group_id = p_base.peer_group_id)
		 LEFT JOIN customer_wg_peer sso_base
		   ON sso_base.id = r.sso_via_wg_peer_id AND sso_base.client_id = sv.client_id
		 LEFT JOIN customer_wg_peer sso_peer
		   ON sso_peer.node_id = ? AND sso_peer.status <> 'revoked'
		  AND sso_peer.client_id = sso_base.client_id
		  AND (sso_peer.id = sso_base.id OR sso_peer.peer_group_id = sso_base.peer_group_id)
		 LEFT JOIN customer_wg_peer dns_base
		   ON dns_base.id = r.dns_resolver_via_wg_peer_id AND dns_base.client_id = sv.client_id
		 LEFT JOIN customer_wg_peer dns_peer
		   ON dns_peer.node_id = ? AND dns_peer.status <> 'revoked'
		  AND dns_peer.client_id = dns_base.client_id
		  AND (dns_peer.id = dns_base.id OR dns_peer.peer_group_id = dns_base.peer_group_id)
		 -- Anchor routes plus fan-out copies (active_active/failover peers live
		 -- only in route_node_assignments; without this peers pushed routes: 0).
		 WHERE (r.caddy_node_id = ?
		        OR EXISTS (SELECT 1 FROM route_node_assignments rna
		                    WHERE rna.route_id = r.id AND rna.node_id = ?))
		   AND r.status IN ('dns_ok','active','pending_ssl')
		   -- Defence in depth: only advanceRoute should be able to put a route
		   -- in a serving status, and it refuses unverified ones. A status set
		   -- by any other path must still not emit an unproven host matcher.
		   AND COALESCE(r.domain_verified, 0) = 1
		   -- An expired ephemeral route never re-emits, even before the sweep.
		   AND (r.expires_at IS NULL OR r.expires_at > CURRENT_TIMESTAMP)
		 ORDER BY r.id ASC`, nodeID, nodeID, nodeID, nodeID, nodeID)
	if err != nil {
		return nil, nil, false, err
	}
	defer rows.Close()

	var built []caddyapi.Route
	var ids, clientIDs []int64
	// Audit rows are COLLECTED here and written after the iterator is closed:
	// the SQLite pool holds a single connection, so writing from inside the
	// loop waits on a connection this very loop owns (HPG-009).
	var pendingAudit []audit.Entry
	notes := map[int64]compileNote{}
	foreignPrimary := map[int64]int64{} // route -> client whose backend is foreign
	for rows.Next() {
		var (
			id, clientID                   int64
			domain, aliases                string
			aliasesVerified                string
			wildcardEnabled                bool
			wildcardZone                   string
			path                           string
			port                           int
			scheme                         string
			skipTLS                        bool
			ws, fhttps, h2, h3, sslEnabled bool
			ip                             string
			tunnelResolverIP               string
			kind                           string
			redirURL                       string
			redirCode                      int
			cacheEnabled                   bool
			cachePublic                    bool
			cacheTTL                       int
			headersJSON                    string
			maintMode                      bool
			maintMsg                       string
			cacheVary                      string
			accessAllow                    string
			accessDeny                     string
			accessBlockAll                 bool
			maintenanceAllow               string
			customCfg                      string
		)
		var viaPeerID, editableBackendOwner sql.NullInt64
		var resolveNodeSide bool
		var peerStatus sql.NullString
		var baUser, baHash string
		var ssoProviderURL, ssoCopyHeadersRaw, ssoTrustedProxies string
		var ssoPathsRaw, ssoHostsRaw string
		var ssoStrictMode bool
		var ssoResolverIP string
		var ssoViaPeerID, dnsViaPeerID sql.NullInt64
		var portalProtect, portalHasGrants bool
		var portalPublicPathsRaw string
		var upstreamExternal bool
		var upstreamHostHeader, proxySecretEnc string
		var stripPathPrefix bool
		var upstreamPath string
		var compressDisabled bool
		var lbPolicy string
		var lbHeaderField, lbCookieName, lbCookieSecret string
		var hActiveURI string
		var hActiveInterval, hActiveTimeout, hActiveStatus, hActiveFails int
		var hPassiveEnabled bool
		var hPassiveFailDur, hPassiveMaxFail int
		var lbTryDurationMs, lbTryIntervalMs int
		var rateEnabled bool
		var rateWindow, rateKey string
		var rateMaxEvents int
		var wafEnabled, wafBlocking bool
		var wafDirectives string
		var geoMode, geoCountries string
		var geoResponseCode int
		var geoFailClosed bool
		var geoAllowCIDRs string
		var geoContinents string
		var geoBlockCIDRs sql.NullString
		var errOverride bool
		var errHTML, errLogo, errBrand, errBg string
		var outboundIPMode, outboundIP string
		var planAllowEgress bool
		var planRateRPM int
		var dnsResolverIP, dnsResolverPeerIP, dnsAddressFamily string
		var requireClientCert bool
		var mtlsCACertPEM string
		var tlsPQOnly bool
		var dialTimeoutMs, responseHeaderTimeoutMs int
		var clGeoAction, clGeoRedirect, clGeoTitle, clGeoMessage, clGeoLogo, clGeoBg string
		if err := rows.Scan(&id, &clientID, &domain, &aliases, &aliasesVerified, &wildcardEnabled, &wildcardZone, &path, &port, &scheme, &skipTLS, &ws, &fhttps, &h2, &h3, &sslEnabled, &ip,
			&tunnelResolverIP, &editableBackendOwner,
			&kind, &redirURL, &redirCode, &cacheEnabled, &cacheTTL, &cachePublic, &headersJSON,
			&maintMode, &maintMsg, &cacheVary, &accessAllow, &accessDeny,
			&accessBlockAll, &maintenanceAllow, &customCfg,
			&viaPeerID, &peerStatus, &resolveNodeSide, &baUser, &baHash,
			&ssoProviderURL, &ssoCopyHeadersRaw, &ssoTrustedProxies,
			&ssoPathsRaw, &ssoHostsRaw,
			&ssoStrictMode,
			&ssoResolverIP, &ssoViaPeerID,
			&portalProtect, &portalHasGrants, &portalPublicPathsRaw,
			&upstreamExternal, &upstreamHostHeader, &proxySecretEnc,
			&stripPathPrefix, &upstreamPath,
			&compressDisabled,
			&lbPolicy,
			&lbHeaderField, &lbCookieName, &lbCookieSecret,
			&hActiveURI, &hActiveInterval, &hActiveTimeout, &hActiveStatus, &hActiveFails,
			&hPassiveEnabled, &hPassiveFailDur, &hPassiveMaxFail,
			&lbTryDurationMs, &lbTryIntervalMs,
			&rateEnabled, &rateWindow, &rateMaxEvents, &rateKey,
			&wafEnabled, &wafBlocking, &wafDirectives,
			&geoMode, &geoCountries,
			&geoResponseCode, &geoFailClosed, &geoAllowCIDRs,
			&geoContinents, &geoBlockCIDRs,
			&errOverride, &errHTML, &errLogo, &errBrand, &errBg,
			&outboundIPMode, &outboundIP, &planAllowEgress, &planRateRPM,
			&dnsResolverIP, &dnsResolverPeerIP, &dnsAddressFamily, &dnsViaPeerID,
			&requireClientCert, &mtlsCACertPEM, &tlsPQOnly,
			&dialTimeoutMs, &responseHeaderTimeoutMs,
			&clGeoAction, &clGeoRedirect, &clGeoTitle, &clGeoMessage, &clGeoLogo, &clGeoBg); err != nil {
			return nil, nil, false, err
		}
		// Re-check plan entitlement at build time so revoking the flag takes effect immediately.
		if !planAllowEgress {
			outboundIPMode = "default"
			outboundIP = ""
		}
		// The plan's rate_limit_rpm caps the route limiter at build time, so
		// lowering it also clamps routes saved before the cap existed.
		if planRateRPM > 0 {
			// A plan bucket may group visitors together but must never split one.
			allowed := []string{"static", "{http.request.remote.host}", "{http.request.client_ip}", "{http.vars.client_ip}"}
			if !rateEnabled || !slices.Contains(allowed, rateKey) {
				rateKey = ""
			}
		}
		rateEnabled, rateWindow, rateMaxEvents = PlanRateLimit(rateEnabled, rateWindow, rateMaxEvents, planRateRPM)
		var ssoCopyHeaders []string
		for _, h := range strings.FieldsFunc(ssoCopyHeadersRaw, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
			if v := strings.TrimSpace(h); v != "" {
				ssoCopyHeaders = append(ssoCopyHeaders, v)
			}
		}
		var ssoTrusted []string
		for _, p := range strings.FieldsFunc(ssoTrustedProxies, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if v := strings.TrimSpace(p); v != "" {
				ssoTrusted = append(ssoTrusted, v)
			}
		}
		// Resolve 'random' egress to a stable concrete IP so static Caddy config can use it.
		if outboundIPMode == "random" {
			if picked := resolveRandomEgressIP(nodeOutboundIPs, id); picked != "" {
				outboundIP = picked
			} else {
				outboundIPMode = "default"
			}
		}
		// Skip routes pointing at a missing or revoked tunnel rather than
		// silently falling back to the static backend_ip - Caddy returning
		// 502 is preferable to "huh, my traffic suddenly bypassed the VPN".
		if viaPeerID.Valid && (!peerStatus.Valid || peerStatus.String == "revoked") {
			s.Logger.Warn("skipping route without a usable tunnel on this node",
				"route_id", id, "domain", domain, "peer_id", viaPeerID.Int64, "node_id", nodeID)
			continue
		}
		// The same rule for the SSO and DNS tunnel peers: a fan-out copy on a
		// node that holds no peer of that tunnel would resolve the IdP / backend
		// name through public DNS. Skip the copy (as for a missing backend peer)
		// instead; copies on nodes with the peer are unaffected. The DNS peer
		// only matters where the node itself resolves a name (failoverRoutesSQL
		// applies the same conditions).
		if (ssoProviderURL != "" && ssoViaPeerID.Valid && ssoResolverIP == "") ||
			(dnsViaPeerID.Valid && dnsResolverIP == "" && dnsResolverPeerIP == "" && (resolveNodeSide || upstreamExternal)) {
			s.Logger.Warn("skipping route: its SSO/DNS tunnel peer is not on this node",
				"route_id", id, "domain", domain, "node_id", nodeID)
			notes[id] = compileNote{compileNotEmitted, "SSO or DNS tunnel peer is not on this node"}
			continue
		}
		// A client-edited backend_ip must not be another client's tunnel peer
		// on this node: picking a tunnel explicitly is ownership-checked, and
		// typing its address must not bypass that. Decided once the pool is
		// known: an enabled pool replaces the single dial.
		if kind != "redirect" && editableBackendOwner.Valid && foreignTunnelBackend(tunnelOwners, ip, editableBackendOwner.Int64) {
			foreignPrimary[id] = editableBackendOwner.Int64
		}
		// Only PROVEN aliases become host matchers: an alias whose ownership was
		// never demonstrated would otherwise intercept the real owner's traffic.
		proven := map[string]bool{}
		for _, a := range splitHostList(aliasesVerified) {
			proven[a] = true
		}
		hosts := []string{domain}
		// "*.zone" needs no TXT proof (only a platform admin can verify it, see
		// HostsUpdate); BuildNodeConfig emits it only with the zone's DNS-01 policy.
		wildcardHostZone := ""
		for _, a := range splitHostList(aliases) {
			// A bad alias must not drop the primary's deny rules and let a
			// broader sibling serve the protected path.
			if !proven[a] || !caddyapi.ValidHostMatcher(a) {
				continue
			}
			if wildcardEnabled && wildcardZone != "" && a == "*."+wildcardZone && (path == "" || path == "/") {
				wildcardHostZone = wildcardZone
				continue
			}
			if a != domain {
				hosts = append(hosts, a)
			}
		}
		hosts, validHosts := caddyapi.NormalizeHostMatchers(hosts)
		if !validHosts {
			notes[id] = compileNote{compileNotEmitted, "invalid domain host matcher"}
			continue
		}
		var vary []string
		if cacheVary != "" {
			for _, p := range strings.Split(cacheVary, ",") {
				if v := strings.TrimSpace(p); v != "" {
					vary = append(vary, v)
				}
			}
		}
		splitCIDRs := func(s string) []string {
			if s == "" {
				return nil
			}
			out := []string{}
			for _, p := range strings.FieldsFunc(s, func(r rune) bool {
				return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
			}) {
				if v := strings.TrimSpace(p); v != "" {
					out = append(out, v)
				}
			}
			return out
		}
		allowList := splitCIDRs(accessAllow)
		denyList := splitCIDRs(accessDeny)
		maintAllowList := splitCIDRs(maintenanceAllow)
		if !sslEnabled {
			fhttps = false
		}
		var headers map[string]string
		if headersJSON != "" {
			_ = json.Unmarshal([]byte(headersJSON), &headers)
			// Stored values are NOT dropped here: an unsafe placeholder
			// quarantines the whole route at emission time (HPG-001), so a
			// tenant cannot silently lose a gate and keep serving.
		}
		// Hostname-via-tunnel-DNS feature is disabled at build time.
		// External route: the upstream FQDN (ip) is intentionally a hostname,
		// re-enforce the allowlist and decrypt the inbound bearer. Skip the
		// route entirely (never emit an ungated/disallowed external proxy)
		// if either fails - an emitted route without its gate is an open relay.
		external := upstreamExternal
		proxySecret := ""
		externalWild := false
		if external {
			exact, wild := s.externalHostMatch(ip)
			// A wildcard-only hit is pinned and re-screened public at emission.
			externalWild = !exact && wild
			if !exact && (!wild || !validDomain(strings.ToLower(ip))) {
				s.Logger.Warn("external route host not allowlisted, skipping", "route_id", id, "host", ip)
				notes[id] = compileNote{compileNotEmitted, "external upstream host is not allow-listed"}
				continue
			}
			if proxySecretEnc != "" {
				if s.DecryptSecret == nil {
					s.Logger.Error("external route secret undecryptable (no key), skipping", "route_id", id)
					notes[id] = compileNote{compileNotEmitted, "external upstream secret cannot be decrypted"}
					continue
				}
				sec, derr := s.DecryptSecret(proxySecretEnc)
				if derr != nil {
					s.Logger.Error("external route secret decrypt failed, skipping", "route_id", id, "err", derr)
					notes[id] = compileNote{compileNotEmitted, "external upstream secret cannot be decrypted"}
					continue
				}
				proxySecret = sec
			}
		}
		// A tunnel backend name is dialed at the peer address the panel
		// screened, never at whatever the tenant's own DNS answers
		// (HPG-SEC-001a); node-side resolution is the super_admin waiver.
		if dialIP := tunnelBackendDial(external, resolveNodeSide, ip, tunnelResolverIP); dialIP != ip {
			// Only the tenant's explicit resolver choice is worth a line; the
			// peer the panel auto-bound is only honoured under the waiver.
			if dnsResolverIP != "" {
				s.Logger.Warn("tunnel backend name dialed at the peer address; node-side DNS resolution needs the super_admin waiver",
					"route_id", id, "domain", domain, "backend", ip)
			}
			ip, dnsResolverIP, dnsResolverPeerIP = dialIP, "", ""
		}
		backendResolver := ""
		// lb_cookie_secret is stored encrypted at rest (SECRET-02); decrypt for
		// the Caddy push. Legacy plaintext rows fall through unchanged.
		if lbCookieSecret != "" && s.DecryptSecret != nil {
			if dec, derr := s.DecryptSecret(lbCookieSecret); derr == nil {
				lbCookieSecret = dec
			}
		}
		// Resolve geo-block response: a client's own customisation wins over the
		// panel-wide default (empty client action = inherit the default).
		gb := geoDefault
		if strings.TrimSpace(clGeoAction) != "" {
			gb = geoBlockCfg{clGeoAction, clGeoRedirect, clGeoTitle, clGeoMessage, clGeoLogo, clGeoBg}
		}
		// An enabled auth gate that cannot be emitted must not silently vanish.
		// mTLS respects the operator's mtls.fail_open; the portal never does.
		portalReady := s.PanelInternalHost != "" && s.PanelInternalPort != 0
		mtlsEnforceable := sslEnabled && mtlsCACertPEM != "" && caddyapi.MTLSCAUsable(mtlsCACertPEM)
		if wafEnabled {
			clean, dropped := caddyapi.SanitizeWAFDirectives(wafDirectives)
			if dropped {
				s.Logger.Warn("unparseable WAF directives dropped from config", "route_id", id)
			}
			wafDirectives = appendWAFDirectives(clean, wafSuppressionDirectives(wafSups, id))
		}
		built = append(built, caddyapi.Route{
			ID:           fmt.Sprintf("%d", id),
			Hosts:        hosts,
			WildcardZone: wildcardHostZone,
			PathPrefix:   path,
			UpstreamIP:   ip,
			// Node-side resolution is the operator's explicit waiver, not
			// something a tunnel grants: a tunnel name is dialed at the peer.
			ResolveNodeSide:       resolveNodeSide,
			UpstreamPort:          port,
			BackendResolver:       backendResolver,
			UpstreamScheme:        scheme,
			UpstreamSkipTLSVerify: skipTLS,
			WebSocket:             ws,
			ForceHTTPS:            fhttps,
			HTTP2:                 h2,
			HTTP3:                 h3,
			Headers:               headers,
			Kind:                  kind,
			RedirectURL:           redirURL,
			RedirectCode:          redirCode,
			CacheEnabled:          cacheEnabled,
			CachePublic:           cachePublic,
			CacheTTLSeconds:       cacheTTL,
			CacheVary:             vary,
			MaintenanceMode:       maintMode,
			MaintenanceMessage:    maintMsg,
			AccessAllow:           allowList,
			AccessDeny:            denyList,
			AccessBlockAll:        accessBlockAll,
			MaintenanceAllow:      maintAllowList,
			CustomHandlers:        customCfg,
			BasicAuthUser:         baUser,
			BasicAuthBcrypt:       baHash,
			SSOProviderURL:        ssoProviderURL,
			SSOCopyHeaders:        ssoCopyHeaders,
			SSOTrustedProxies:     ssoTrusted,
			SSOPaths:              splitCIDRs(ssoPathsRaw),
			SSOHosts:              splitCIDRs(ssoHostsRaw),
			// SSO-via-tunnel: peer IP is used as static dial host (port
			// comes from SSO Provider URL). No DNS lookup attempted - peer
			// must expose the IdP port on its host network.
			SSOResolver:   ssoResolverIP,
			SSOStrictMode: ssoStrictMode,

			// Built-in forward-auth portal. Verify + login are dialed at the
			// panel (same internal host:port as the self-bootstrap route). Plain
			// HTTP over the internal network; the panel sets the protected-host
			// cookie itself. Skipped entirely when PanelInternalHost is unset.
			PortalProtect: portalProtect && portalReady && portalHasGrants,
			PortalDial:    s.portalDial(),
			// Portal is an explicit per-route opt-in: no verifier and no grantee
			// both mean deny, never silently serve the backend to the public.
			PortalDenyOnMisconfig: portalProtect && (!portalReady || !portalHasGrants),
			PortalNoGrants:        portalProtect && portalReady && !portalHasGrants,
			PortalPublicPaths:     splitCIDRs(portalPublicPathsRaw),

			// External HTTPS upstream: SNI + Host both use the stored header
			// (falls back to the FQDN in the builder); ProxySecret gates inbound.
			External:                external,
			ExternalWildcard:        externalWild,
			UpstreamSNI:             upstreamHostHeader,
			UpstreamHostHeader:      upstreamHostHeader,
			ProxySecret:             proxySecret,
			StripPathPrefix:         stripPathPrefix,
			UpstreamPathPrefix:      upstreamPath,
			CompressDisabled:        compressDisabled,
			LBPolicy:                lbPolicy,
			LBHeaderField:           lbHeaderField,
			LBCookieName:            lbCookieName,
			LBCookieSecret:          lbCookieSecret,
			WeightedLBAvailable:     s.WeightedLBAvailable,
			LBTryDurationMs:         lbTryDurationMs,
			LBTryIntervalMs:         lbTryIntervalMs,
			DialTimeoutMs:           dialTimeoutMs,
			ResponseHeaderTimeoutMs: responseHeaderTimeoutMs,
			HealthURI:               hActiveURI,
			HealthIntervalSecs:      hActiveInterval,
			HealthTimeoutSecs:       hActiveTimeout,
			HealthExpectStatus:      hActiveStatus,
			HealthFails:             hActiveFails,
			HealthPassive:           hPassiveEnabled,
			HealthFailDurationSecs:  hPassiveFailDur,
			HealthMaxFails:          hPassiveMaxFail,

			RateLimitEnabled:         rateEnabled,
			RateLimitWindow:          rateWindow,
			RateLimitMaxEvents:       rateMaxEvents,
			RateLimitKey:             rateKey,
			RateLimitModuleAvailable: s.RateLimitModuleAvailable,
			WAFEnabled:               wafEnabled,
			WAFBlocking:              wafBlocking,
			WAFDirectives:            wafDirectives,
			WAFModuleAvailable:       s.WAFModuleAvailable,
			GeoMode:                  geoMode,
			GeoCountries:             geoCountries,
			GeoModuleAvailable:       s.GeoModuleAvailable && geoip.HasCountryDB(),
			GeoResponseCode:          geoResponseCode,
			GeoFailClosed:            geoFailClosed,
			GeoAllowCIDRs:            geoAllowCIDRs,
			GeoContinents:            geoContinents,
			GeoBlockCIDRs:            geoBlockCIDRs.String,
			GeoBlockAction:           gb.action,
			GeoRedirectURL:           gb.redirectURL,
			GeoBlockTitle:            gb.title,
			GeoBlockMessage:          gb.message,
			GeoBlockBranding:         caddyapi.ErrorBranding{Brand: geoBrand, LogoURL: gb.logoURL, BgColor: gb.bgColor},

			// Per-route error/maintenance page override (else node-wide branding).
			CustomErrorOverride: errOverride,
			CustomErrorHTML:     errHTML,
			CustomErrorBranding: caddyapi.ErrorBranding{LogoURL: errLogo, Brand: errBrand, BgColor: errBg},

			OutboundIPMode: outboundIPMode,
			OutboundIP:     outboundIP,

			DNSResolverIP:          dnsResolverIP,
			DNSResolverViaWGPeerIP: dnsResolverPeerIP,
			DNSAddressFamily:       dnsAddressFamily,

			// mTLS client-cert enforcement only over TLS, and only when the
			// selected CA is still active AND parsable (JOIN yields '' otherwise).
			RequireClientCert: requireClientCert && mtlsEnforceable,
			MTLSCACertPEM:     mtlsCACertPEM,
			// No enforceable policy + fail-closed operator setting = deny the
			// route instead of serving it with no client-cert requirement.
			MTLSDenyOnMisconfig: requireClientCert && !mtlsEnforceable && !mtlsFailOpen,
			// PQ-only is a TLS connection policy, so it is meaningless (and
			// unreachable) without TLS on this host.
			TLSPQOnly:    tlsPQOnly && sslEnabled,
			PanelBaseURL: panelBaseURL(s.AskURL),
		})
		// Audit the quarantine: BuildRoute replaces the whole route with a 503,
		// so without this the operator sees an outage with no stated cause.
		if reason := caddyapi.CustomHandlerQuarantine(built[len(built)-1]); reason != "" {
			s.Logger.Error("route quarantined: custom handler chain rejected",
				"route_id", id, "domain", domain, "reason", reason)
			notes[id] = compileNote{compileQuarantined, "custom handler chain rejected: " + reason}
			pendingAudit = append(pendingAudit, audit.Entry{
				ActorType: audit.ActorSystem,
				Action:    "route.custom_handlers.quarantined",
				Entity:    "route",
				EntityID:  fmt.Sprintf("%d", id),
				Meta:      map[string]any{"domain": domain, "reason": reason},
			})
		}
		// Audit when require_client_cert=1 but enforcement is skipped (no active
		// CA, SSL off, unparsable PEM, or mtls_ca_id NULL).
		if requireClientCert && !mtlsEnforceable {
			pendingAudit = append(pendingAudit, audit.Entry{
				ActorType: audit.ActorSystem,
				Action:    "route.mtls.pushed_without_tls",
				Entity:    "route",
				EntityID:  fmt.Sprintf("%d", id),
				Meta:      map[string]any{"domain": domain, "fail_open": mtlsFailOpen},
			})
		}
		ids = append(ids, id)
		clientIDs = append(clientIDs, clientID)
	}
	// Iteration errors are as fatal as the query error: a half-read route set
	// would publish a node config missing whatever the driver stopped on.
	if err := rows.Err(); err != nil {
		return nil, nil, false, fmt.Errorf("route scan: %w", err)
	}
	// Release the connection BEFORE any write below (HPG-009).
	rows.Close()
	for _, e := range pendingAudit {
		audit.Write(ctx, s.DB, s.Logger, nil, e)
	}

	// Attach additional backends (route_upstreams) in one batched query to
	// avoid N+1; zero-row routes keep their single-dial primary.
	// None of these are best-effort: a policy that cannot be READ is not the
	// same as a policy that does not exist, and publishing the difference
	// would replace a live config with a weaker one (HPG-005).
	if err := firstErrOf(
		s.attachRouteUpstreams(ctx, built, ids),
		s.attachLocationRules(ctx, built, ids),
		s.attachBasicAuthUsers(ctx, built, ids),
		s.attachMTLSPathRules(ctx, built, ids),
		s.attachMTLSRevocations(ctx, built, ids),
	); err != nil {
		return nil, nil, false, err
	}
	s.attachRBACTokens(built, ids, nodeID)
	// Fail-closed re-screen of every dial target; must run after the upstream
	// and location-rule attachments, which add targets of their own.
	built, ids, drops, unfinished, err := s.screenHTTPTargets(ctx, nodeID, built, ids, clientIDs)
	if err != nil {
		return nil, nil, false, err
	}
	for _, d := range drops {
		if rid, cerr := strconv.ParseInt(d.route.ID, 10, 64); cerr == nil {
			notes[rid] = compileNote{compileTargetRejected, d.part + ": " + d.cause.Error()}
		}
	}
	built, ids = s.dropForeignPrimaries(built, ids, foreignPrimary, tunnelOwners, notes)
	// Record why a quarantined route serves a 503.
	for i, r := range built {
		// A credential placeholder stored before saving it was refused is
		// emptied at render (BuildRoute) so the site keeps serving.
		r, fields := caddyapi.StripTenantCredentialPlaceholders(r)
		if len(fields) > 0 {
			s.Logger.Warn("credential placeholder removed from stored route config",
				"route_id", ids[i], "fields", fields)
		}
		if reason := caddyapi.TenantTemplateQuarantine(r); reason != "" {
			s.Logger.Error("route quarantined: invalid stored config", "route_id", ids[i], "reason", reason)
			notes[ids[i]] = compileNote{compileQuarantined, reason}
		} else if reason := built[i].NormalizeCIDRs(); reason != "" {
			notes[ids[i]] = compileNote{compileQuarantined, reason}
		} else if r.MTLSDenyOnMisconfig || r.PortalDenyOnMisconfig {
			notes[ids[i]] = compileNote{compileDenied, denyReason(r)}
		}
	}
	s.recordCompileNotes(ctx, ids, notes)
	s.applyWAFQuarantine(ctx, built, ids)
	// Emission order, not DB id order: a catch-all ahead of a narrower sibling
	// on the same host would shadow it. ids must follow the same permutation -
	// buildOneRoute pairs ids[i] with built[i].
	if ord := caddyapi.EmissionOrder(built); len(ids) == len(built) {
		sortedBuilt := make([]caddyapi.Route, len(built))
		sortedIDs := make([]int64, len(ids))
		for k, i := range ord {
			sortedBuilt[k] = built[i]
			sortedIDs[k] = ids[i]
		}
		built, ids = sortedBuilt, sortedIDs
	}
	return built, ids, unfinished, nil
}

// attachBasicAuthUsers loads route_basic_auth_users in one IN(...) query and
// maps them onto the built routes. Routes with users get BasicAuthUsers set;
// routes without rows keep the legacy single-user BasicAuthUser/BasicAuthBcrypt.
func (s *Service) attachBasicAuthUsers(ctx context.Context, built []caddyapi.Route, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	idx := make(map[int64]int, len(ids))
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		idx[id] = i
		ph[i] = "?"
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT route_id, username, bcrypt_hash
		   FROM route_basic_auth_users
		  WHERE route_id IN (`+strings.Join(ph, ",")+`)
		  ORDER BY route_id, username ASC`, args...)
	if err != nil {
		// Basic Auth users are a REQUIRED policy: an unreadable set would
		// publish the route with only its legacy single user, or none.
		return fmt.Errorf("route_basic_auth_users load failed: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var rid int64
		var u caddyapi.BasicAuthUser
		if err := rows.Scan(&rid, &u.Username, &u.Hash); err != nil {
			return fmt.Errorf("route_basic_auth_users scan: %w", err)
		}
		if i, ok := idx[rid]; ok {
			built[i].BasicAuthUsers = append(built[i].BasicAuthUsers, u)
		}
	}
	return rows.Err()
}

// attachMTLSPathRules loads mtls_path_rules for the given route IDs in one
// batch query and sets MTLSPathRules on each matching route.
func (s *Service) attachMTLSPathRules(ctx context.Context, built []caddyapi.Route, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	idx := make(map[int64]int, len(ids))
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		idx[id] = i
		ph[i] = "?"
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT pr.route_id, ro.name, pr.path_pattern
		   FROM mtls_path_rules pr
		   JOIN mtls_roles ro ON ro.id = pr.required_role_id
		  WHERE pr.route_id IN (`+strings.Join(ph, ",")+`)
		  ORDER BY pr.route_id, pr.id ASC`, args...)
	if err != nil {
		// Per-path role rules are the only thing standing between a valid
		// client cert and a path it has no role for.
		return fmt.Errorf("mtls_path_rules load failed: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var rid int64
		var role, pattern string
		if err := rows.Scan(&rid, &role, &pattern); err != nil {
			return fmt.Errorf("mtls_path_rules scan: %w", err)
		}
		if i, ok := idx[rid]; ok {
			built[i].MTLSPathRules = append(built[i].MTLSPathRules, caddyapi.MTLSPathRule{
				PathPattern:  pattern,
				RequiredRole: role,
			})
		}
	}
	return rows.Err()
}

// attachMTLSRevocations sets each mTLS route's revoked-leaf fingerprints. Expired
// leaves are skipped: the handshake already rejects them.
func (s *Service) attachMTLSRevocations(ctx context.Context, built []caddyapi.Route, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	idx := make(map[int64]int, len(ids))
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		idx[id] = i
		ph[i] = "?"
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT r.id, c.cert_pem
		   FROM routes r
		   JOIN mtls_issued_certs c ON c.ca_id = r.mtls_ca_id
		  WHERE r.id IN (`+strings.Join(ph, ",")+`)
		    AND r.require_client_cert = 1 AND c.status = 'revoked'
		  ORDER BY r.id, c.id`, args...)
	if err != nil {
		// Publishing without the list would re-admit every revoked cert.
		return fmt.Errorf("mtls revocations load failed: %w", err)
	}
	defer rows.Close()
	now := time.Now()
	for rows.Next() {
		var rid int64
		var certPEM string
		if err := rows.Scan(&rid, &certPEM); err != nil {
			return fmt.Errorf("mtls revocations scan: %w", err)
		}
		c, err := mtls.ParseCert(certPEM)
		if err != nil || !now.Before(c.NotAfter) {
			continue
		}
		if i, ok := idx[rid]; ok {
			built[i].MTLSRevokedFingerprints = append(built[i].MTLSRevokedFingerprints, mtls.FingerprintOf(c))
		}
	}
	return rows.Err()
}

// attachRBACTokens stamps the per-(node, route) mTLS RBAC check token onto
// every route that runs a forward_auth role check. The token proves to the
// panel that the check subrequest comes from a node the control plane actually
// placed the route on, instead of from any host that happens to sit inside the
// mesh or trusted-proxy CIDRs (MTLS-01). No key configured = no token: the
// panel then falls back to its allow-list-only behaviour.
func (s *Service) attachRBACTokens(built []caddyapi.Route, ids []int64, nodeID int64) {
	if len(s.MTLSRBACKey) == 0 || nodeID <= 0 || len(ids) != len(built) {
		return
	}
	for i := range built {
		if len(built[i].MTLSPathRules) == 0 {
			continue
		}
		built[i].RBACNodeID = nodeID
		built[i].RBACToken = security.MTLSRBACToken(s.MTLSRBACKey, nodeID, ids[i])
	}
}

// panelBaseURL extracts scheme://host from a full URL (e.g. AskURL).
func panelBaseURL(askURL string) string {
	if askURL == "" {
		return ""
	}
	u, err := url.Parse(askURL)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// attachRouteUpstreams fills caddyapi.Route.Upstreams for the built routes via
// a single IN(...) query over route_upstreams, ordered positionally so
// weighted_round_robin weights stay aligned with the emitted dial order.
// dropForeignPrimaries removes the routes whose primary backend is another
// client's tunnel address unless an enabled pool, screened and free of such
// addresses, is what the renderer dials instead. Runs after screening: a pool
// whose members all dropped falls back to the primary.
func (s *Service) dropForeignPrimaries(built []caddyapi.Route, ids []int64, foreign map[int64]int64,
	owners map[netip.Addr]int64, notes map[int64]compileNote) ([]caddyapi.Route, []int64) {
	if len(foreign) == 0 {
		return built, ids
	}
	outRoutes, outIDs := built[:0], ids[:0]
	for i, r := range built {
		if owner, ok := foreign[ids[i]]; ok && !poolFreeOfForeignTunnels(r, owners, owner) {
			s.Logger.Warn("skipping route whose backend is another client's tunnel", "route_id", ids[i], "hosts", r.Hosts)
			notes[ids[i]] = compileNote{compileTargetRejected, "service backend is another client's tunnel address"}
			continue
		}
		outRoutes, outIDs = append(outRoutes, r), append(outIDs, ids[i])
	}
	return outRoutes, outIDs
}

// poolFreeOfForeignTunnels reports whether r dials a pool instead of its
// primary and no pool member is a tunnel address of a client other than owner.
func poolFreeOfForeignTunnels(r caddyapi.Route, owners map[netip.Addr]int64, owner int64) bool {
	if r.External || len(r.Upstreams) == 0 {
		return false
	}
	for _, u := range r.Upstreams {
		if foreignTunnelBackend(owners, u.Host, owner) {
			return false
		}
	}
	return true
}

func (s *Service) attachRouteUpstreams(ctx context.Context, built []caddyapi.Route, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	idx := make(map[int64]int, len(ids))
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		idx[id] = i
		ph[i] = "?"
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT route_id, host, port, weight, COALESCE(max_requests,0), COALESCE(enabled,1)
		   FROM route_upstreams
		  WHERE route_id IN (`+strings.Join(ph, ",")+`)
		  ORDER BY route_id, sort_order ASC, id ASC`, args...)
	if err != nil {
		return fmt.Errorf("route_upstreams load failed: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var rid int64
		var host string
		var port, weight, maxReq int
		var enabled bool
		if err := rows.Scan(&rid, &host, &port, &weight, &maxReq, &enabled); err != nil {
			return fmt.Errorf("route_upstreams scan: %w", err)
		}
		// Soft-disabled upstreams are excluded from the emitted pool.
		if !enabled {
			continue
		}
		if i, ok := idx[rid]; ok {
			built[i].Upstreams = append(built[i].Upstreams, caddyapi.Upstream{
				Host:        host,
				Port:        port,
				Weight:      weight,
				MaxRequests: maxReq,
			})
		}
	}
	return rows.Err()
}

func (s *Service) attachLocationRules(ctx context.Context, built []caddyapi.Route, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	idx := make(map[int64]int, len(ids))
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		idx[id] = i
		ph[i] = "?"
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT route_id, path_glob, action, COALESCE(upstream_host,''), COALESCE(upstream_port,0),
		        upstream_scheme, COALESCE(redirect_url,''), COALESCE(redirect_code,308), COALESCE(rewrite_uri,'')
		   FROM route_location_rules
		  WHERE route_id IN (`+strings.Join(ph, ",")+`)
		  ORDER BY route_id, sort_order ASC, id ASC`, args...)
	if err != nil {
		// A location rule can be a `block` action, so a skipped set widens
		// what the route serves.
		return fmt.Errorf("route_location_rules load failed: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var rid int64
		var rule caddyapi.LocationRule
		if err := rows.Scan(&rid, &rule.Path, &rule.Action, &rule.UpstreamHost, &rule.UpstreamPort,
			&rule.UpstreamScheme, &rule.RedirectURL, &rule.RedirectCode, &rule.RewriteURI); err != nil {
			return fmt.Errorf("route_location_rules scan: %w", err)
		}
		// Unsafe rewrite/redirect targets are NOT dropped here: they quarantine
		// the whole route at emission time (HPG-001).
		if i, ok := idx[rid]; ok {
			built[i].LocationRules = append(built[i].LocationRules, rule)
		}
	}
	return rows.Err()
}

// buildWildcardPolicies returns one WildcardPolicy per DISTINCT zone among
// this node's active wildcard routes that has a dns_providers row. The
// credential is decrypted here; a zone whose secret is missing/undecryptable
// or whose provider is unsupported is SKIPPED (logged, zone only) so the node
// never emits a DNS-01 policy without a working credential - which would fail
// the entire /load. Returns nil when the gate is off (default).
func (s *Service) buildWildcardPolicies(ctx context.Context, nodeID int64) []caddyapi.WildcardPolicy {
	if !s.DNS01ModuleAvailable || s.DecryptSecret == nil {
		return nil
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT DISTINCT dp.name, dp.provider, dp.api_token_enc
		   FROM routes r
		   JOIN dns_providers dp ON dp.name = r.wildcard_zone
		  WHERE (r.caddy_node_id = ?
		         OR EXISTS (SELECT 1 FROM route_node_assignments rna
		                     WHERE rna.route_id = r.id AND rna.node_id = ?))
		    AND r.wildcard_enabled = 1 AND r.ssl_enabled = 1 AND r.domain_verified = 1
		    AND r.status IN ('dns_ok','active','pending_ssl')`+serviceActiveSQL+`
		  ORDER BY dp.name ASC`, nodeID, nodeID)
	if err != nil {
		s.Logger.Error("wildcard: policy query failed, no DNS-01 policy emitted", "node_id", nodeID, "err", err)
		return nil
	}
	defer rows.Close()
	var out []caddyapi.WildcardPolicy
	for rows.Next() {
		var zone, provider, enc string
		if err := rows.Scan(&zone, &provider, &enc); err != nil {
			continue
		}
		if _, ok := caddyapi.DNSProviderBySlug(provider); !ok {
			s.Logger.Warn("wildcard: unsupported provider, skipping", "zone", zone, "provider", provider)
			continue
		}
		blob, derr := s.DecryptSecret(enc)
		if derr != nil || blob == "" {
			s.Logger.Error("wildcard: credential decrypt failed, skipping zone", "zone", zone)
			continue
		}
		// Decode the JSON field map; legacy cloudflare rows hold a bare token.
		fields := caddyapi.DecodeDNSFields(provider, blob)
		if len(fields) == 0 {
			s.Logger.Error("wildcard: credential blob unusable, skipping zone", "zone", zone)
			continue
		}
		if _, verr := caddyapi.ValidateDNSFields(provider, fields); verr != nil {
			// The module would fail the node's whole /load on this credential.
			s.Logger.Error("wildcard: credential rejected by DNS module format check, skipping zone", "zone", zone)
			continue
		}
		out = append(out, caddyapi.WildcardPolicy{Zone: zone, Provider: provider, Fields: fields})
	}
	if err := rows.Err(); err != nil {
		// A half-read policy set would drop a zone's credential silently.
		s.Logger.Error("wildcard: policy iteration failed, no DNS-01 policy emitted", "err", err)
		return nil
	}
	return out
}

// buildManualCertsForNode returns operator-imported certs to load into this
// node's Caddy cert pool: every manual_cert linked to a route this node serves
// (direct caddy_node_id or a route_node_assignments fan-out), with its private
// key decrypted. Same node-membership + status filter as buildRoutesForNode so
// a cert is only shipped when its route is actually emitted. Unlinked certs
// (route_id NULL) are stored-only and never pushed - the link is the binding.
func (s *Service) buildManualCertsForNode(ctx context.Context, nodeID int64) []caddyapi.ManualCertPEM {
	if s.DB == nil || s.DecryptSecret == nil {
		return nil
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT mc.cert_pem, COALESCE(mc.chain_pem,''), mc.key_pem_enc
		   FROM manual_certs mc
		   JOIN routes r ON r.id = mc.route_id
		  WHERE (r.caddy_node_id = ?
		         OR EXISTS (SELECT 1 FROM route_node_assignments rna
		                     WHERE rna.route_id = r.id AND rna.node_id = ?))
		    AND r.ssl_enabled = 1
		    AND r.status IN ('dns_ok','active','pending_ssl')`+serviceActiveSQL+`
		  ORDER BY mc.id ASC`, nodeID, nodeID)
	if err != nil {
		s.Logger.Error("manual certs: query failed", "node_id", nodeID, "err", err)
		return nil
	}
	defer rows.Close()
	var out []caddyapi.ManualCertPEM
	for rows.Next() {
		var certPEM, chainPEM, keyEnc string
		if err := rows.Scan(&certPEM, &chainPEM, &keyEnc); err != nil {
			continue
		}
		key, derr := s.DecryptSecret(keyEnc)
		if derr != nil || key == "" {
			// Never emit a cert with no key: Caddy would reject the whole /load.
			s.Logger.Error("manual certs: key decrypt failed, skipping", "node_id", nodeID)
			continue
		}
		// Caddy's load_pem wants leaf + chain in one PEM blob.
		bundle := strings.TrimRight(certPEM, "\n")
		if c := strings.TrimSpace(chainPEM); c != "" {
			bundle += "\n" + c
		}
		out = append(out, caddyapi.ManualCertPEM{CertPEM: bundle, KeyPEM: key})
	}
	if err := rows.Err(); err != nil {
		s.Logger.Error("manual certs: iteration failed", "node_id", nodeID, "err", err)
	}
	return out
}

// routeNeedsFullLoad reports whether routeID carries config that lives outside
// the incremental @id surface: wildcard DNS-01 (tls.automation.policies) or a
// per-SNI TLS connection policy (mTLS client auth, PQ-only), which also drives
// strict_sni_host. Publishing such a route as a bare HTTP route object would
// serve it before its TLS policy exists, so the caller forces a full /load.
// Best-effort: any error returns false (caller proceeds with the normal path).
func (s *Service) routeNeedsFullLoad(ctx context.Context, routeID int64) bool {
	var wildcard, clientCert, pqOnly bool
	if err := s.DB.QueryRowContext(ctx,
		`SELECT COALESCE(wildcard_enabled,0), COALESCE(require_client_cert,0), COALESCE(tls_pq_only,0)
		   FROM routes WHERE id = ?`, routeID).Scan(&wildcard, &clientCert, &pqOnly); err != nil {
		return false
	}
	return wildcard || clientCert || pqOnly
}

// Compile outcome recorded per route so an operator sees why a host that reads
// "active" in the panel is serving a 503 or nothing at all (HPG-022).
const (
	compileOK             = "ok"
	compileQuarantined    = "quarantined"
	compileDenied         = "denied"
	compileTargetRejected = "target_rejected"
	compileNotEmitted     = "not_emitted"
)

// compileNote is one route's last compile outcome.
type compileNote struct {
	status string
	reason string
}

// CompileResult is the persisted last-compile outcome of one route.
type CompileResult struct {
	Status string
	Reason string
	At     time.Time
}

// denyReason names the gate that could not be emitted, for the compile note.
func denyReason(r caddyapi.Route) string {
	switch {
	case r.PortalNoGrants:
		return "access portal protection is on but no group or user is granted access"
	case r.PortalDenyOnMisconfig:
		return "access portal verifier is not configured"
	default:
		return "client certificate enforcement could not be emitted"
	}
}

// recordCompileNotes persists the outcome of this build: the problem routes by
// name, every other emitted route back to "ok". Writes are guarded on a real
// change so a reconcile loop does not rewrite every row on every pass.
// Best-effort by design - a failed bookkeeping write must not fail a push.
func (s *Service) recordCompileNotes(ctx context.Context, ids []int64, notes map[int64]compileNote) {
	if s.DB == nil {
		return
	}
	now := time.Now().UTC()
	for id, n := range notes {
		if _, err := s.DB.ExecContext(ctx,
			`UPDATE routes SET last_compile_status=?, last_compile_reason=?, last_compile_at=?
			  WHERE id=? AND (last_compile_status<>? OR COALESCE(last_compile_reason,'')<>?)`,
			n.status, n.reason, now, id, n.status, n.reason); err != nil && s.Logger != nil {
			s.Logger.Warn("compile status not recorded", "route_id", id, "err", err)
		}
	}
	var ok []any
	ph := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, bad := notes[id]; bad {
			continue
		}
		ok = append(ok, id)
		ph = append(ph, "?")
	}
	if len(ok) == 0 {
		return
	}
	args := append([]any{compileOK, "", now}, ok...)
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE routes SET last_compile_status=?, last_compile_reason=?, last_compile_at=?
		  WHERE id IN (`+strings.Join(ph, ",")+`) AND last_compile_status<>'`+compileOK+`'`,
		args...); err != nil && s.Logger != nil {
		s.Logger.Warn("compile status not cleared", "err", err)
	}
}

// CompileResults returns the last recorded compile outcome for the given
// routes. Routes with no row (or never compiled since the upgrade) are absent:
// "unknown" must not be rendered as "checked and fine".
func (s *Service) CompileResults(ctx context.Context, ids []int64) (map[int64]CompileResult, error) {
	out := map[int64]CompileResult{}
	if s.DB == nil || len(ids) == 0 {
		return out, nil
	}
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		ph[i] = "?"
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, COALESCE(last_compile_status,''), COALESCE(last_compile_reason,''), last_compile_at
		   FROM routes WHERE id IN (`+strings.Join(ph, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var st, reason string
		var at sql.NullTime
		if err := rows.Scan(&id, &st, &reason, &at); err != nil {
			return nil, err
		}
		if st == "" {
			continue
		}
		out[id] = CompileResult{Status: st, Reason: reason, At: at.Time}
	}
	return out, rows.Err()
}
