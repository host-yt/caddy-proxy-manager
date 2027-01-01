package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
	"github.com/host-yt/caddy-proxy-manager/internal/reseller"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

// scopeCheckStream verifies the caller may act on a stream by resolving its
// service and deferring to scopeCheckService. True for super_admin / no scope.
func (h *AdminHandlers) scopeCheckStream(ctx context.Context, sess *auth.Session, streamID int64) bool {
	if h.scopeExempt(sess) {
		return true
	}
	db := h.DB()
	if db == nil {
		return false
	}
	var svcID int64
	if err := db.QueryRowContext(ctx, "SELECT service_id FROM stream_routes WHERE id = ?", streamID).Scan(&svcID); err != nil {
		return false
	}
	return h.scopeCheckService(ctx, sess, svcID)
}

// Streams admin: CRUD on stream_routes (TCP/UDP L4 forwards via the
// caddy-l4 module embedded in the custom Caddy build). Admin-only;
// customers don't get a stream-proxy surface in the client portal MVP.

// ---- data types ----

type streamRow struct {
	ID                int64
	Protocol          string
	ListenPort        int
	UpstreamPort      int
	BackendIP         string
	NodeName          string
	NodeHostname      string
	Status            string
	QuarantineReason  string // why the emission screen parked this row; empty when healthy
	Tag               string
	CreatedAt         string
	MatchMode         string
	MatchValues       string // CSV of SNI/host values; preserved on edit to avoid silent data loss
	LBPolicy          string
	ProxyProtoIn      string
	ProxyProtoOut     string
	ProxyProtoTrusted string // CSV of balancer CIDRs allowed to send a PROXY header
	CIDRAllow         string // CSV; rendered on edit so a save doesn't wipe access control
	CIDRDeny          string
}

// Quarantined reports whether the row is parked by the destination screen.
func (s streamRow) Quarantined() bool { return s.Status == "quarantined" }

type streamUpstreamRow struct {
	ID      int64
	Address string
	Weight  int
}

// streamEditData backs the streams edit page (GET /admin/streams/{id}/edit).
type streamEditData struct {
	baseAdminData
	Stream    streamRow
	Upstreams []streamUpstreamRow
	Nodes     []hostsNewNode
}

type streamsData struct {
	baseAdminData
	Streams         []streamRow
	Nodes           []hostsNewNode
	ModuleAvailable bool
	Form            streamForm
}

type streamForm struct {
	Protocol          string
	ListenPort        string
	UpstreamPort      string
	BackendIP         string
	NodeID            string
	Tag               string
	MatchMode         string
	MatchValues       string // newline or comma-separated
	LBPolicy          string
	ProxyProtoIn      string
	ProxyProtoOut     string
	ProxyProtoTrusted string // newline or comma-separated
	CIDRAllow         string // newline or comma-separated
	CIDRDeny          string
	// Upstreams for multi-upstream form (address:weight pairs, one per line)
	UpstreamsRaw string
}

// ---- validation helpers ----

// validMatchMode checks the match_mode enum.
func validMatchMode(s string) bool {
	return s == "any" || s == "sni" || s == "http_host" || s == "rdp"
}

// validLBPolicy checks the lb_policy enum.
func validLBPolicy(s string) bool {
	return s == "round_robin" || s == "random" || s == "least_conn" || s == "first"
}

// parseProxyProtoTrusted validates the balancer CIDRs allowed to send an
// inbound PROXY header; enabling PROXY-in without one would trust any client.
func parseProxyProtoTrusted(ppIn, raw string) ([]string, error) {
	trusted, err := parseCIDRList(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("proxy_proto_trusted: %v", err)
	}
	if ppIn != "none" && len(trusted) == 0 {
		return nil, errors.New("PROXY protocol in requires at least one trusted balancer CIDR")
	}
	return trusted, nil
}

// validProxyProto checks proxy_proto_in/out enum.
func validProxyProto(s string) bool {
	return s == "none" || s == "v1" || s == "v2"
}

// parseCIDRList validates each CIDR in a CSV/newline list and returns the
// trimmed valid entries. Returns an error string on first invalid entry.
func parseCIDRList(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	raw = strings.ReplaceAll(raw, "\n", ",")
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q", p)
		}
		out = append(out, prefix.String())
	}
	return out, nil
}

// parseCSVList splits comma or newline-separated strings into trimmed tokens.
func parseCSVList(raw string) []string {
	raw = strings.ReplaceAll(raw, "\n", ",")
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parseStreamMatchValues(mode, raw string) ([]string, error) {
	values := parseCSVList(raw)
	if mode == "any" {
		return values, nil
	}
	if mode == "rdp" {
		return rdpLoginPrefixes(values)
	}
	hosts, err := caddyapi.NormalizeStreamMatchValues(mode, values)
	if err != nil {
		return nil, err
	}
	if len(hosts) != len(values) {
		return nil, errors.New("duplicate host in match_values")
	}
	if len(joinCSV(hosts)) > 65535 {
		return nil, errors.New("match_values exceeds the storage limit")
	}
	return hosts, nil
}

// joinCSV joins a slice for DB storage.
func joinCSV(ss []string) string { return strings.Join(ss, ",") }

// ---- handlers ----

// StreamsList renders /admin/streams.
func (h *AdminHandlers) StreamsList(w http.ResponseWriter, r *http.Request) {
	d := streamsData{
		baseAdminData:   h.base(r, "Stream proxy (TCP/UDP)"),
		ModuleAvailable: h.Routes != nil && h.Routes.Layer4ModuleAvailable,
		Form:            streamForm{Protocol: "tcp", MatchMode: "any", LBPolicy: "round_robin", ProxyProtoIn: "none", ProxyProtoOut: "none"},
	}
	db := h.DB()
	if db == nil {
		h.render(w, "streams", d)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	d.Nodes = h.loadNodeOptions(ctx)
	// Scope: non-super_admins see only streams whose service belongs to an
	// assigned client (streams are self-provisioned per client like hosts).
	streamWhere := ""
	var streamArgs []any
	if allowed, all, ok := h.adminClientScope(ctx, middleware.SessionFromContext(r.Context())); !ok || !all {
		if len(allowed) == 0 {
			streamWhere = " WHERE 1=0"
		} else {
			ids := make([]int64, 0, len(allowed))
			for id := range allowed {
				ids = append(ids, id)
			}
			streamWhere = " WHERE sv.client_id IN (" + placeholders(len(ids)) + ")"
			for _, id := range ids {
				streamArgs = append(streamArgs, id)
			}
		}
	}
	rows, err := db.QueryContext(ctx,
		`SELECT sr.id, sr.protocol, sr.listen_port, sr.upstream_port,
		        COALESCE(NULLIF(sr.backend_ip_override,''), sv.backend_ip), n.name, n.public_hostname,
		        CASE WHEN sr.quarantined_at IS NOT NULL THEN 'quarantined' ELSE sr.status END,
		        COALESCE(sr.quarantine_reason,''),
		        COALESCE(sr.tag,''),
		        DATE_FORMAT(sr.created_at, '%Y-%m-%d %H:%i'),
		        COALESCE(sr.match_mode,'any'),
		        COALESCE(sr.lb_policy,'round_robin'),
		        COALESCE(sr.proxy_proto_in,'none'),
		        COALESCE(sr.proxy_proto_out,'none')
		 FROM stream_routes sr
		 JOIN services sv     ON sv.id = sr.service_id
		 JOIN caddy_nodes n   ON n.id = sr.caddy_node_id`+streamWhere+`
		 ORDER BY sr.listen_port ASC, sr.id ASC`, streamArgs...)
	if err != nil {
		h.Logger.Warn("streams list", "err", err)
		d.Error = i18n.Message(d.Lang, "Could not load L4 streams. Refresh to retry; if it persists, check the panel logs for 'streams list'.")
		h.render(w, "streams", d)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var s streamRow
		if err := rows.Scan(&s.ID, &s.Protocol, &s.ListenPort, &s.UpstreamPort,
			&s.BackendIP, &s.NodeName, &s.NodeHostname, &s.Status, &s.QuarantineReason,
			&s.Tag, &s.CreatedAt,
			&s.MatchMode, &s.LBPolicy, &s.ProxyProtoIn, &s.ProxyProtoOut); err == nil {
			d.Streams = append(d.Streams, s)
		}
	}
	h.render(w, "streams", d)
}

// StreamsCreate handles POST /admin/streams/new. Same admin-self
// provisioning pattern as HostsCreate: any backend_ip auto-creates a
// services row under the admin's _admin-self plan.
func (h *AdminHandlers) StreamsCreate(w http.ResponseWriter, r *http.Request) {
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	if h.Routes == nil || !h.Routes.Layer4ModuleAvailable {
		redirectWithFlash(w, r, "/admin/streams", "", "L4 module not enabled (set LAYER4_AVAILABLE=1 and rebuild the Caddy image)")
		return
	}
	sess := middleware.SessionFromContext(r.Context())
	if sess == nil {
		http.Error(w, "no session", http.StatusUnauthorized)
		return
	}
	_ = r.ParseForm()
	form := streamForm{
		Protocol:          strings.TrimSpace(r.FormValue("protocol")),
		ListenPort:        strings.TrimSpace(r.FormValue("listen_port")),
		UpstreamPort:      strings.TrimSpace(r.FormValue("upstream_port")),
		BackendIP:         strings.TrimSpace(r.FormValue("backend_ip")),
		NodeID:            strings.TrimSpace(r.FormValue("node_id")),
		Tag:               strings.TrimSpace(r.FormValue("tag")),
		MatchMode:         strings.TrimSpace(r.FormValue("match_mode")),
		MatchValues:       strings.TrimSpace(r.FormValue("match_values")),
		LBPolicy:          strings.TrimSpace(r.FormValue("lb_policy")),
		ProxyProtoIn:      strings.TrimSpace(r.FormValue("proxy_proto_in")),
		ProxyProtoOut:     strings.TrimSpace(r.FormValue("proxy_proto_out")),
		ProxyProtoTrusted: strings.TrimSpace(r.FormValue("proxy_proto_trusted")),
		CIDRAllow:         strings.TrimSpace(r.FormValue("cidr_allow")),
		CIDRDeny:          strings.TrimSpace(r.FormValue("cidr_deny")),
		UpstreamsRaw:      strings.TrimSpace(r.FormValue("upstreams_raw")),
	}

	// Validate and normalise enum fields.
	switch form.Protocol {
	case "tcp", "udp", "both":
	default:
		form.Protocol = "tcp"
	}
	if !validMatchMode(form.MatchMode) {
		form.MatchMode = "any"
	}
	if !validLBPolicy(form.LBPolicy) {
		form.LBPolicy = "round_robin"
	}
	if !validProxyProto(form.ProxyProtoIn) {
		form.ProxyProtoIn = "none"
	}
	if !validProxyProto(form.ProxyProtoOut) {
		form.ProxyProtoOut = "none"
	}

	listenPort, _ := strconv.Atoi(form.ListenPort)
	upstreamPort, _ := strconv.Atoi(form.UpstreamPort)
	nodeID, _ := strconv.ParseInt(form.NodeID, 10, 64)
	if listenPort <= 0 || listenPort > 65535 || upstreamPort <= 0 || upstreamPort > 65535 {
		redirectWithFlash(w, r, "/admin/streams", "", "ports must be 1..65535")
		return
	}
	if msg := reservedListenPortMsg(listenPort, form.MatchMode, form.Protocol, form.ProxyProtoIn); msg != "" {
		redirectWithFlash(w, r, "/admin/streams", "", msg)
		return
	}
	if udpWebPort(listenPort, form.Protocol) && sess.Role != "super_admin" {
		redirectWithFlash(w, r, "/admin/streams", "", udpWebPortDenied)
		return
	}
	if nodeID == 0 || form.BackendIP == "" {
		redirectWithFlash(w, r, "/admin/streams", "", "node and backend IP are required")
		return
	}
	if ip := net.ParseIP(form.BackendIP); ip == nil {
		redirectWithFlash(w, r, "/admin/streams", "", "backend IP is not a valid address")
		return
	} else if security.IsDangerousProxyBackend(ip) {
		// SSRF: block loopback/link-local/metadata backends (RFC1918 stays allowed).
		redirectWithFlash(w, r, "/admin/streams", "", "backend address is not allowed")
		return
	}

	cidrAllow, err := parseCIDRList(form.CIDRAllow)
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "cidr_allow: invalid CIDR")
		return
	}
	cidrDeny, err := parseCIDRList(form.CIDRDeny)
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "cidr_deny: invalid CIDR")
		return
	}
	ppTrusted, err := parseProxyProtoTrusted(form.ProxyProtoIn, form.ProxyProtoTrusted)
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", err.Error())
		return
	}
	matchValues, err := parseStreamMatchValues(form.MatchMode, form.MatchValues)
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", err.Error())
		return
	}
	extraUpstreams, upErr := parseUpstreamsRaw(form.UpstreamsRaw)
	if upErr != "" {
		redirectWithFlash(w, r, "/admin/streams", "", upErr)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	// Streams bind a port on a shared node under the caller's own client - a
	// client-scoped admin has no such surface and must not create one.
	limited, ok := h.selfProvisionScope(ctx, sess)
	if !ok {
		redirectWithFlash(w, r, "/admin/streams", "", "forbidden: your account is scoped to assigned clients")
		return
	}

	// Avoid provisioning a service for a listener the package excludes.
	if err := reseller.RequireFeatures(ctx, db, sess.ResellerID, "l4"); err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "stream listeners are outside your package bounds")
		return
	}

	// Infra deny list is independent of the permissive RFC1918 policy: a node's
	// own WG/private address hosts an unauthenticated Caddy admin API.
	infra, infraErr := streamguard.LoadInfraTargets(ctx, db)
	if infraErr != nil {
		h.Logger.Warn("stream create: infra deny list unavailable", "err", infraErr)
		redirectWithFlash(w, r, "/admin/streams", "", "backend screening unavailable, try again")
		return
	}
	if err := infra.ScreenTarget(upstreamPort, form.BackendIP); err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "backend "+err.Error())
		return
	}
	var nodeGroupID int64
	if err := db.QueryRowContext(ctx, placementNodeGroupSQL, nodeID).Scan(&nodeGroupID); err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "node not found, not approved, disabled or draining")
		return
	}
	if err := h.checkPlacement(ctx, sess, nodeGroupID); err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", errPlacementNotGranted.Error())
		return
	}
	clientID, err := lookupAdminClient(ctx, db, sess.UserID, sess.ResellerID)
	if errors.Is(err, errSelfClientOutOfScope) {
		redirectWithFlash(w, r, "/admin/streams", "", err.Error())
		return
	}
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "could not provision admin client")
		return
	}
	extraUpstreams, err = screenOwnedStreamUpstreams(ctx, db, infra, h.Logger, nodeID, clientID, form.BackendIP, extraUpstreams)
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", err.Error())
		return
	}
	planID, err := ensureAdminPlan(ctx, db, nodeGroupID)
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "could not provision admin plan")
		return
	}
	scope := reseller.FeatureScope{Limited: limited, ResellerID: sess.ResellerID, ClientID: clientID}
	if msg := streamPortClash(ctx, db, scope, nodeID, form.Protocol, listenPort, form.MatchMode, matchValues, 0, true); msg != "" {
		redirectWithFlash(w, r, "/admin/streams", "", msg)
		return
	}

	var tagVal sql.NullString
	if form.Tag != "" {
		if len(form.Tag) > 64 {
			form.Tag = form.Tag[:64]
		}
		tagVal = sql.NullString{String: form.Tag, Valid: true}
	}
	// Database errors can include submitted values. Keep them out of the redirect URL.
	createFailed := func(operation string, err error) {
		h.Logger.Warn(operation, "err", sanitizeErr(err))
		redirectWithFlash(w, r, "/admin/streams", "", "could not create stream")
	}
	tx, err := db.BeginTx(ctx, streamTxOptions())
	if err != nil {
		createFailed("stream create begin", err)
		return
	}
	defer rollbackTx(tx)
	// The node may have started draining or changed groups during preflight.
	lockedGroup, err := lockPlacementGroup(ctx, tx, nodeID)
	if err != nil || !lockedGroup.Valid || lockedGroup.Int64 != nodeGroupID {
		redirectWithFlash(w, r, "/admin/streams", "", "node unavailable, draining or moved to another group")
		return
	}
	// A missing self-client owned no tunnels during screening. If an existing
	// client was replaced, its screened destinations cannot be reused.
	ownerID, err := ensureAdminClientTx(ctx, tx, sess.UserID, sess.ResellerID)
	if errors.Is(err, errSelfClientOutOfScope) || (err == nil && clientID != 0 && ownerID != clientID) {
		redirectWithFlash(w, r, "/admin/streams", "", errSelfClientOutOfScope.Error())
		return
	}
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "could not provision admin client")
		return
	}
	scope.ClientID = ownerID
	var override sql.NullString
	serviceID, err := ensureAdminService(ctx, tx, h.Quota, ownerID, form.BackendIP, upstreamPort, planID, nodeGroupID)
	if errors.Is(err, routes.ErrForeignTunnel) && len(extraUpstreams) > 0 {
		// The service backend can be inherited by other routes. Use a screened
		// member there and keep the unused primary local to this stream.
		host, _, splitErr := net.SplitHostPort(extraUpstreams[0].Address)
		if splitErr == nil {
			serviceID, err = ensureAdminService(ctx, tx, h.Quota, ownerID, host, upstreamPort, planID, nodeGroupID)
			override = sql.NullString{String: form.BackendIP, Valid: true}
		}
	}
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "could not provision admin service")
		return
	}
	rid, err := scope.ServiceOwner(ctx, tx, serviceID)
	if err != nil || reseller.RequireNodeGroup(ctx, tx, rid, nodeGroupID) != nil ||
		reseller.RequireFeatures(ctx, tx, rid, "l4") != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "stream listeners are outside your package bounds")
		return
	}
	if msg, err := lockedPortClash(ctx, tx, scope, nodeID, form.Protocol, listenPort, form.MatchMode, matchValues, 0); err != nil || msg != "" {
		if err != nil {
			createFailed("stream port check", err)
			return
		}
		redirectWithFlash(w, r, "/admin/streams", "", msg)
		return
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO stream_routes
		   (service_id, caddy_node_id, protocol, listen_port, upstream_port, status, tag,
		    match_mode, match_values, share_key, lb_policy, proxy_proto_in, proxy_proto_out,
		    cidr_allow, cidr_deny, proxy_proto_trusted, backend_ip_override)
		 VALUES (?, ?, ?, ?, ?, 'active', ?,
		         ?, ?, ?, ?, ?, ?,
		         ?, ?, ?, ?)`,
		serviceID, nodeID, form.Protocol, listenPort, upstreamPort, tagVal,
		form.MatchMode, joinCSV(matchValues), streamShareKey(form.MatchMode, listenPort, matchValues),
		form.LBPolicy, form.ProxyProtoIn, form.ProxyProtoOut,
		joinCSV(cidrAllow), joinCSV(cidrDeny), joinCSV(ppTrusted), override)
	if err != nil {
		if strings.Contains(err.Error(), "Duplicate entry") {
			redirectWithFlash(w, r, "/admin/streams", "", fmt.Sprintf("port %d/%s already mapped on this node", listenPort, form.Protocol))
			return
		}
		createFailed("stream insert", err)
		return
	}
	streamID, err := res.LastInsertId()
	if err != nil {
		createFailed("stream insert ID", err)
		return
	}

	if err := insertStreamUpstreams(ctx, tx, streamID, extraUpstreams); err != nil {
		createFailed("stream_upstreams insert", err)
		return
	}
	if err := tx.Commit(); err != nil {
		createFailed("stream create commit", err)
		return
	}

	go func() {
		defer recoverBg(h.Logger, "resync")
		ctx2, cancel2 := context.WithTimeout(h.Routes.BackgroundCtx(), 30*time.Second)
		defer cancel2()
		_ = h.Routes.Resync(ctx2, nodeID)
	}()

	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(sess), Action: "admin.stream.create", Entity: "stream_route",
		EntityID: itoa64(streamID),
		Meta: map[string]any{
			"protocol": form.Protocol, "listen_port": listenPort,
			"upstream_port": upstreamPort, "backend_ip": form.BackendIP, "node_id": nodeID,
			"match_mode": form.MatchMode, "lb_policy": form.LBPolicy,
		},
	})
	redirectWithFlash(w, r, "/admin/streams", fmt.Sprintf("Stream %s :%d → %s:%d created", form.Protocol, listenPort, form.BackendIP, upstreamPort), "")
}

// StreamsEdit renders GET /admin/streams/{id}/edit.
func (h *AdminHandlers) StreamsEdit(w http.ResponseWriter, r *http.Request) {
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	id, _ := strconv.ParseInt(chiURLParamHosts(r, "id"), 10, 64)
	if id == 0 {
		http.Redirect(w, r, "/admin/streams", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if !h.scopeCheckStream(ctx, middleware.SessionFromContext(r.Context()), id) {
		redirectWithFlash(w, r, "/admin/streams", "", "stream not found")
		return
	}

	d := streamEditData{baseAdminData: h.base(r, "Edit stream")}
	if err := db.QueryRowContext(ctx,
		`SELECT sr.id, sr.protocol, sr.listen_port, sr.upstream_port,
		        COALESCE(NULLIF(sr.backend_ip_override,''), sv.backend_ip), n.name, n.public_hostname,
		        CASE WHEN sr.quarantined_at IS NOT NULL THEN 'quarantined' ELSE sr.status END,
		        COALESCE(sr.quarantine_reason,''),
		        COALESCE(sr.tag,''),
		        DATE_FORMAT(sr.created_at, '%Y-%m-%d %H:%i'),
		        COALESCE(sr.match_mode,'any'),
		        COALESCE(sr.match_values,''),
		        COALESCE(sr.lb_policy,'round_robin'),
		        COALESCE(sr.proxy_proto_in,'none'),
		        COALESCE(sr.proxy_proto_out,'none'),
		        COALESCE(sr.proxy_proto_trusted,''),
		        COALESCE(sr.cidr_allow,''), COALESCE(sr.cidr_deny,'')
		 FROM stream_routes sr
		 JOIN services sv ON sv.id = sr.service_id
		 JOIN caddy_nodes n ON n.id = sr.caddy_node_id
		 WHERE sr.id = ?`, id).Scan(
		&d.Stream.ID, &d.Stream.Protocol, &d.Stream.ListenPort, &d.Stream.UpstreamPort,
		&d.Stream.BackendIP, &d.Stream.NodeName, &d.Stream.NodeHostname, &d.Stream.Status,
		&d.Stream.QuarantineReason, &d.Stream.Tag, &d.Stream.CreatedAt,
		&d.Stream.MatchMode, &d.Stream.MatchValues, &d.Stream.LBPolicy, &d.Stream.ProxyProtoIn, &d.Stream.ProxyProtoOut,
		&d.Stream.ProxyProtoTrusted,
		&d.Stream.CIDRAllow, &d.Stream.CIDRDeny,
	); err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "stream not found")
		return
	}
	// Load additional upstreams.
	urows, err := db.QueryContext(ctx,
		`SELECT id, address, weight FROM stream_upstreams WHERE stream_route_id = ?
		 ORDER BY sort_order ASC, id ASC`, id)
	if err == nil {
		defer urows.Close()
		for urows.Next() {
			var u streamUpstreamRow
			if err := urows.Scan(&u.ID, &u.Address, &u.Weight); err == nil {
				d.Upstreams = append(d.Upstreams, u)
			}
		}
	}
	d.Nodes = h.loadNodeOptions(ctx)
	h.render(w, "streams_edit", d)
}

// One UDP stream owns 80/443 for the whole node, so tenants cannot claim it.
const udpWebPortDenied = "only a super admin can put a UDP stream on port 80 or 443"

func udpWebPort(port int, protocol string) bool {
	return protocol == "udp" && (port == 80 || port == 443)
}

// reservedListenPortMsg blocks ports that would clash with Caddy's own
// listeners. 80/443 take two kinds of stream: RDP, which rides on the HTTP
// server's TCP listener (caddyapi.SharesHTTPPort) and takes PROXY headers from
// the node-level setting, and plain UDP (WireGuard), which is free to bind
// because srv0 speaks only h1/h2, so nothing else listens on udp 80/443.
func reservedListenPortMsg(port int, matchMode, protocol, ppIn string) string {
	p := itoa64(int64(port))
	switch {
	case port == 2019:
		return "listen_port 2019 is reserved (admin)"
	case port != 80 && port != 443:
		return ""
	case matchMode == "any" && protocol == "udp":
		if ppIn != "none" && ppIn != "" {
			return "PROXY protocol in cannot be set on port " + p + "/udp"
		}
		return ""
	case matchMode != "rdp":
		return "listen_port " + p + " is reserved for HTTP/HTTPS; only an RDP (tcp) or a plain UDP (match mode any) stream can use it"
	case protocol != "tcp":
		return "RDP on shared port " + p + " must use protocol tcp"
	case ppIn != "none" && ppIn != "":
		return "PROXY protocol in cannot be set on shared port " + p + "; use the node's PROXY protocol setting"
	}
	return ""
}

// streamShareKey is the stored share_key: ” for a stream that owns its
// port, else what tells RDP streams on one shared port apart. The unique
// index (node, port, protocol, share_key) is the DB-level backstop for the
// overlap check in rdpPrefixClash.
func streamShareKey(matchMode string, port int, prefixes []string) string {
	if matchMode != "rdp" || (port != 80 && port != 443) {
		return ""
	}
	if len(prefixes) == 0 {
		return "rdp:*"
	}
	p := slices.Clone(prefixes)
	slices.Sort(p)
	return "rdp:" + strings.Join(p, ",")
}

// rdpLoginRe is the login-prefix charset: what RDP clients put in the
// mstshash cookie (user, domain/user, user@realm), nothing a regexp or a
// Caddy placeholder could read as syntax.
var rdpLoginRe = regexp.MustCompile(`^[a-z0-9._@/-]{1,16}$`)

// rdpLoginPrefixes normalises the login prefixes of an RDP stream: lowercase,
// trimmed, deduplicated. Empty means the stream takes every login. The joined
// list must fit share_key (VARCHAR(255) behind "rdp:"), which also bounds the
// work here and in rdpPrefixClash.
func rdpLoginPrefixes(in []string) ([]string, error) {
	const maxJoined = 255 - len("rdp:")
	var out []string
	seen := make(map[string]struct{})
	joined := -1 // no leading comma
	for _, v := range in {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		if !rdpLoginRe.MatchString(v) {
			return nil, fmt.Errorf("login prefix %q: use 1-16 of a-z 0-9 . _ @ / -", v)
		}
		if joined += 1 + len(v); joined > maxJoined {
			return nil, fmt.Errorf("too many login prefixes: at most %d characters in total", maxJoined)
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out, nil
}

// streamPortClash checks that the stream can take its listener. An RDP stream
// on 80/443 shares the port with other RDP streams told apart by login
// prefix; everything else needs the port to itself (checked only when
// portChanged, since a stored stream already owns its port).
func streamPortClash(ctx context.Context, db streamQuerier, scope reseller.FeatureScope, nodeID int64, protocol string, port int, matchMode string, prefixes []string, excludeID int64, portChanged bool) string {
	shared := matchMode == "rdp" && (port == 80 || port == 443)
	if matchMode == "rdp" && !shared && len(prefixes) > 0 {
		return "login prefixes are only used on the shared ports 80/443"
	}
	if shared {
		return rdpPrefixClash(ctx, db, scope, nodeID, port, prefixes, excludeID)
	}
	if portChanged {
		return listenPortClash(ctx, db, nodeID, protocol, port, excludeID)
	}
	return ""
}

// rowsQuerier is *sql.DB or *sql.Tx.
type rowsQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// streamQuerier is *sql.DB or *sql.Tx.
type streamQuerier interface {
	rowsQuerier
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const (
	streamPortSQL       = `SELECT listen_port FROM stream_routes WHERE id = ?`
	streamPortLockSQL   = streamPortSQL + ` FOR UPDATE`
	streamRDPRowSQL     = `SELECT id FROM stream_rdp_lock WHERE id = 1`
	streamRDPRowLockSQL = streamRDPRowSQL + ` FOR UPDATE`
)

// A listener committed during the lock wait must be visible to the clash check.
func streamTxOptions() *sql.TxOptions {
	if store.ForUpdate() != "" {
		return &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	}
	return nil
}

// lockedPortClash re-runs streamPortClash inside the write transaction,
// holding the stream_rdp_lock row. Neither check is backed by a unique key
// ("both" overlaps tcp and udp; RDP prefixes span every node), so without the
// lock two concurrent saves could both pass and both commit; the lock row
// serialises every listener reservation. SQLite needs no lock: its pool is a
// single connection.
//
// excludeID is the stream being edited (0 on create). Whether its port
// changes is decided from its row read here under a row lock, not from the
// handler's earlier read, which a concurrent edit may have made stale. A
// stream keeping the port it owns right now, off the shared RDP ports, needs
// no listener check and skips the global lock.
func lockedPortClash(ctx context.Context, tx *sql.Tx, scope reseller.FeatureScope, nodeID int64, protocol string, port int, matchMode string, prefixes []string, excludeID int64) (string, error) {
	portQuery, rdpQuery := streamPortSQL, streamRDPRowSQL
	if store.ForUpdate() != "" {
		portQuery, rdpQuery = streamPortLockSQL, streamRDPRowLockSQL
	}
	portChanged := true
	if excludeID != 0 {
		var stored int
		if err := tx.QueryRowContext(ctx, portQuery, excludeID).Scan(&stored); err != nil {
			return "", err
		}
		portChanged = stored != port
	}
	if !portChanged && (matchMode != "rdp" || (port != 80 && port != 443)) {
		return streamPortClash(ctx, tx, scope, nodeID, protocol, port, matchMode, prefixes, excludeID, false), nil
	}
	var one int
	if err := tx.QueryRowContext(ctx, rdpQuery).Scan(&one); err != nil {
		return "", err
	}
	return streamPortClash(ctx, tx, scope, nodeID, protocol, port, matchMode, prefixes, excludeID, portChanged), nil
}

// rdpPrefixClash keeps login routing unambiguous. Each node+port has at most
// one RDP stream without a prefix (the default), and a prefix may not equal
// or overlap ("w" vs "ww") a prefix used by any RDP stream on any node, so a
// login always names exactly one stream across the whole proxy.
func rdpPrefixClash(ctx context.Context, db rowsQuerier, scope reseller.FeatureScope, nodeID int64, port int, prefixes []string, excludeID int64) string {
	type rdpRow struct {
		node     int64
		port     int
		foreign  bool
		prefixes []string
	}
	rows, err := db.QueryContext(ctx,
		`SELECT sr.caddy_node_id, sr.listen_port, COALESCE(sr.match_values,''), sv.client_id, COALESCE(c.reseller_id,0)
		   FROM stream_routes sr JOIN services sv ON sv.id = sr.service_id LEFT JOIN clients c ON c.id = sv.client_id
		  WHERE sr.match_mode = 'rdp' AND sr.id <> ?`, excludeID)
	if err != nil {
		return "could not check existing RDP streams"
	}
	defer rows.Close()
	var others []rdpRow
	var taken []string
	for rows.Next() {
		var o rdpRow
		var csv string
		var clientID, resellerID int64
		if err := rows.Scan(&o.node, &o.port, &csv, &clientID, &resellerID); err != nil {
			return "could not check existing RDP streams"
		}
		if scope.ResellerID != 0 {
			o.foreign = scope.ResellerID != resellerID
		} else if scope.Limited {
			o.foreign = scope.ClientID != clientID
		}
		o.prefixes = parseCSVList(strings.ToLower(csv))
		taken = append(taken, o.prefixes...)
		others = append(others, o)
	}
	if rows.Err() != nil {
		return "could not check existing RDP streams"
	}
	for _, o := range others {
		// Check both reservation orders under the listener lock.
		if o.node == nodeID && o.port == port && (len(prefixes) == 0 || len(o.prefixes) == 0) {
			if o.foreign {
				return "RDP listener unavailable on this port"
			}
			if len(prefixes) == 0 && len(o.prefixes) == 0 {
				return "this port already has a default RDP stream"
			}
		}
		for _, q := range o.prefixes {
			for _, v := range prefixes {
				if strings.HasPrefix(v, q) || strings.HasPrefix(q, v) {
					if o.foreign {
						return "RDP login prefix unavailable"
					}
					msg := fmt.Sprintf("login prefix %q overlaps %q", v, q)
					if alt := freeLoginPrefix(v, taken); alt != "" {
						msg += fmt.Sprintf("; try %q", alt)
					}
					return msg
				}
			}
		}
	}
	return ""
}

// freeLoginPrefix suggests a prefix close to want that overlaps none of
// taken: want with its last character changed, then with a shorter stem
// ("wwa" next to "ww" gives "wa"), or "" when there is none.
func freeLoginPrefix(want string, taken []string) string {
	for cut := len(want) - 1; cut >= 0; cut-- {
		for _, ch := range "abcdefghijklmnopqrstuvwxyz0123456789" {
			c := want[:cut] + string(ch)
			if c == want || slices.ContainsFunc(taken, func(t string) bool {
				return strings.HasPrefix(c, t) || strings.HasPrefix(t, c)
			}) {
				continue
			}
			return c
		}
	}
	return ""
}

// listenPortClash returns a flash message when another stream on the node
// already binds the port. "both" overlaps tcp and udp, so the unique key alone
// is not enough. excludeID skips the stream being edited.
func listenPortClash(ctx context.Context, db streamQuerier, nodeID int64, protocol string, port int, excludeID int64) string {
	var clash int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM stream_routes
		  WHERE caddy_node_id = ? AND listen_port = ? AND id <> ? AND (protocol = ? OR protocol = 'both' OR ? = 'both')`,
		nodeID, port, excludeID, protocol, protocol).Scan(&clash); err != nil || clash > 0 {
		return fmt.Sprintf("port %d/%s already mapped on this node", port, protocol)
	}
	return ""
}

// StreamsUpdate handles POST /admin/streams/{id}/edit.
func (h *AdminHandlers) StreamsUpdate(w http.ResponseWriter, r *http.Request) {
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	if h.Routes == nil || !h.Routes.Layer4ModuleAvailable {
		redirectWithFlash(w, r, "/admin/streams", "", "L4 module not enabled")
		return
	}
	sess := middleware.SessionFromContext(r.Context())
	if sess == nil {
		http.Error(w, "no session", http.StatusUnauthorized)
		return
	}
	id, _ := strconv.ParseInt(chiURLParamHosts(r, "id"), 10, 64)
	if id == 0 {
		http.Redirect(w, r, "/admin/streams", http.StatusSeeOther)
		return
	}
	if !h.scopeCheckStream(r.Context(), sess, id) {
		redirectWithFlash(w, r, "/admin/streams", "", "stream not found")
		return
	}
	_ = r.ParseForm()

	matchMode := strings.TrimSpace(r.FormValue("match_mode"))
	if !validMatchMode(matchMode) {
		matchMode = "any"
	}
	lbPolicy := strings.TrimSpace(r.FormValue("lb_policy"))
	if !validLBPolicy(lbPolicy) {
		lbPolicy = "round_robin"
	}
	ppIn := strings.TrimSpace(r.FormValue("proxy_proto_in"))
	if !validProxyProto(ppIn) {
		ppIn = "none"
	}
	ppOut := strings.TrimSpace(r.FormValue("proxy_proto_out"))
	if !validProxyProto(ppOut) {
		ppOut = "none"
	}

	cidrAllow, err := parseCIDRList(r.FormValue("cidr_allow"))
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams/"+itoa64(id)+"/edit", "", "cidr_allow: invalid CIDR")
		return
	}
	cidrDeny, err := parseCIDRList(r.FormValue("cidr_deny"))
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams/"+itoa64(id)+"/edit", "", "cidr_deny: invalid CIDR")
		return
	}
	ppTrusted, err := parseProxyProtoTrusted(ppIn, r.FormValue("proxy_proto_trusted"))
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams/"+itoa64(id)+"/edit", "", err.Error())
		return
	}
	matchValues, err := parseStreamMatchValues(matchMode, r.FormValue("match_values"))
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams/"+itoa64(id)+"/edit", "", err.Error())
		return
	}
	extraUpstreams, upErr := parseUpstreamsRaw(strings.TrimSpace(r.FormValue("upstreams_raw")))
	if upErr != "" {
		redirectWithFlash(w, r, "/admin/streams/"+itoa64(id)+"/edit", "", upErr)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	cur, err := loadStreamDestination(ctx, db, id)
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "stream not found")
		return
	}
	// Destination fields are optional in the form: absent means "keep as stored".
	dest := cur.dest
	if v := strings.TrimSpace(r.FormValue("backend_ip")); v != "" {
		dest.BackendIP = v
	}
	if v := strings.TrimSpace(r.FormValue("upstream_port")); v != "" {
		p, convErr := strconv.Atoi(v)
		if convErr != nil {
			redirectWithFlash(w, r, "/admin/streams/"+itoa64(id)+"/edit", "", "upstream port must be a number")
			return
		}
		dest.UpstreamPort = p
	}
	dest.Upstreams = extraUpstreams

	listenPort := cur.listenPort
	if v := strings.TrimSpace(r.FormValue("listen_port")); v != "" {
		p, convErr := strconv.Atoi(v)
		if convErr != nil || p <= 0 || p > 65535 {
			redirectWithFlash(w, r, "/admin/streams/"+itoa64(id)+"/edit", "", "ports must be 1..65535")
			return
		}
		listenPort = p
	}
	// Only claiming the port is restricted; editing a placed stream is not.
	if listenPort != cur.listenPort && udpWebPort(listenPort, cur.protocol) && sess.Role != "super_admin" {
		redirectWithFlash(w, r, "/admin/streams/"+itoa64(id)+"/edit", "", udpWebPortDenied)
		return
	}
	allowed, all, ok := h.adminClientScope(ctx, sess)
	if !ok || (!all && !allowed[cur.clientID]) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	scope := reseller.FeatureScope{Limited: !all, ResellerID: sess.ResellerID, ClientID: cur.clientID}
	// 80/443 is re-checked on every save: switching an RDP stream on a shared
	// port to another mode must not keep the port.
	if listenPort != cur.listenPort || listenPort == 80 || listenPort == 443 || matchMode == "rdp" {
		msg := reservedListenPortMsg(listenPort, matchMode, cur.protocol, ppIn)
		if msg == "" {
			msg = streamPortClash(ctx, db, scope, cur.nodeID, cur.protocol, listenPort, matchMode, matchValues, id, listenPort != cur.listenPort)
		}
		if msg != "" {
			redirectWithFlash(w, r, "/admin/streams/"+itoa64(id)+"/edit", "", msg)
			return
		}
	}

	upd := streamUpdate{
		Scope: scope,

		MatchMode: matchMode, MatchValues: joinCSV(matchValues), LBPolicy: lbPolicy,
		ProxyProtoIn: ppIn, ProxyProtoOut: ppOut, ProxyProtoTrusted: joinCSV(ppTrusted),
		CIDRAllow: joinCSV(cidrAllow), CIDRDeny: joinCSV(cidrDeny),
		Dest: dest, ServiceBackendIP: cur.serviceBackendIP, ListenPort: listenPort, NodeID: cur.nodeID,
		Protocol: cur.protocol, ClientID: cur.clientID, Revision: cur.revision,
	}
	// Screening runs inside the save, so a quarantine can only lift together
	// with a destination that actually passes it.
	if err := saveStreamUpdate(ctx, db, h.Logger, id, upd); err != nil {
		redirectWithFlash(w, r, "/admin/streams/"+itoa64(id)+"/edit", "", err.Error())
		return
	}
	nodeID := cur.nodeID

	go func() {
		defer recoverBg(h.Logger, "resync")
		ctx2, cancel2 := context.WithTimeout(h.Routes.BackgroundCtx(), 30*time.Second)
		defer cancel2()
		_ = h.Routes.Resync(ctx2, nodeID)
	}()

	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(sess), Action: "admin.stream.update", Entity: "stream_route",
		EntityID: itoa64(id),
		Meta: map[string]any{
			"match_mode": matchMode, "lb_policy": lbPolicy,
			"proxy_proto_in": ppIn, "proxy_proto_out": ppOut,
			"backend_ip": dest.BackendIP, "upstream_port": dest.UpstreamPort,
			"quarantine_cleared": cur.quarantined,
		},
	})
	msg := "Stream updated"
	if cur.quarantined {
		msg = "Stream updated - destination passed screening, quarantine cleared"
	}
	redirectWithFlash(w, r, "/admin/streams", msg, "")
}

// StreamsRecheck handles POST /admin/streams/{id}/recheck: re-runs the real
// destination screen so a stream parked against infrastructure that no longer
// exists (decommissioned node) can return to service without being recreated.
func (h *AdminHandlers) StreamsRecheck(w http.ResponseWriter, r *http.Request) {
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	id, _ := strconv.ParseInt(chiURLParamHosts(r, "id"), 10, 64)
	if id == 0 {
		http.Redirect(w, r, "/admin/streams", http.StatusSeeOther)
		return
	}
	sess := middleware.SessionFromContext(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if !h.scopeCheckStream(ctx, sess, id) {
		redirectWithFlash(w, r, "/admin/streams", "", "stream not found")
		return
	}
	cur, err := loadStreamDestination(ctx, db, id)
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "stream not found")
		return
	}
	cleared, reason, err := recheckStreamQuarantine(ctx, db, h.Logger, id)
	if err != nil {
		redirectWithFlash(w, r, "/admin/streams/"+itoa64(id)+"/edit", "", err.Error())
		return
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(sess), Action: "admin.stream.recheck", Entity: "stream_route",
		EntityID: itoa64(id),
		Meta:     map[string]any{"cleared": cleared, "reason": reason},
	})
	if !cleared {
		redirectWithFlash(w, r, "/admin/streams/"+itoa64(id)+"/edit", "", "Still quarantined: "+reason)
		return
	}
	if h.Routes != nil {
		go func() {
			defer recoverBg(h.Logger, "resync")
			ctx2, cancel2 := context.WithTimeout(h.Routes.BackgroundCtx(), 30*time.Second)
			defer cancel2()
			_ = h.Routes.Resync(ctx2, cur.nodeID)
		}()
	}
	redirectWithFlash(w, r, "/admin/streams", "Destination passed screening - quarantine cleared", "")
}

// StreamsDelete handles POST /admin/streams/{id}/delete.
func (h *AdminHandlers) StreamsDelete(w http.ResponseWriter, r *http.Request) {
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	id, _ := strconv.ParseInt(chiURLParamHosts(r, "id"), 10, 64)
	if id == 0 {
		http.Redirect(w, r, "/admin/streams", http.StatusSeeOther)
		return
	}
	sess := middleware.SessionFromContext(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if !h.scopeCheckStream(ctx, sess, id) {
		redirectWithFlash(w, r, "/admin/streams", "", "stream not found")
		return
	}
	var nodeID int64
	if err := db.QueryRowContext(ctx, "SELECT caddy_node_id FROM stream_routes WHERE id = ?", id).Scan(&nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			redirectWithFlash(w, r, "/admin/streams", "", "stream not found")
			return
		}
		redirectWithFlash(w, r, "/admin/streams", "", "lookup failed")
		return
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM stream_routes WHERE id = ?", id); err != nil {
		redirectWithFlash(w, r, "/admin/streams", "", "delete failed: "+sanitizeErr(err))
		return
	}
	go func() {
		defer recoverBg(h.Logger, "resync")
		ctx2, cancel2 := context.WithTimeout(h.Routes.BackgroundCtx(), 30*time.Second)
		defer cancel2()
		_ = h.Routes.Resync(ctx2, nodeID)
	}()
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(sess), Action: "admin.stream.delete", Entity: "stream_route",
		EntityID: itoa64(id),
	})
	redirectWithFlash(w, r, "/admin/streams", "Stream deleted", "")
}

// ---- internal helpers ----

// upstreamEntry represents one parsed upstream address + weight.
type upstreamEntry struct {
	Address string
	Weight  int
}

// streamDestination is everything one stream dials: the primary backend plus
// any extra upstreams. Screening treats it as a unit.
type streamDestination struct {
	BackendIP    string
	UpstreamPort int
	Upstreams    []upstreamEntry
}

// streamUpdate carries every column the edit path writes.
type streamUpdate struct {
	Scope             reseller.FeatureScope
	MatchMode         string
	MatchValues       string
	LBPolicy          string
	ProxyProtoIn      string
	ProxyProtoOut     string
	ProxyProtoTrusted string
	CIDRAllow         string
	CIDRDeny          string
	Dest              streamDestination
	ListenPort        int
	NodeID            int64
	ClientID          int64
	Revision          int64
	Protocol          string // the stream's own; edits never change it
	// ServiceBackendIP is services.backend_ip; the per-stream override is only
	// stored when the destination differs, so shared services stay untouched.
	ServiceBackendIP string
}

// streamCurrent is the stored state the edit and re-check paths start from.
type streamCurrent struct {
	nodeID           int64
	clientID         int64
	protocol         string
	listenPort       int
	matchMode        string
	matchValues      string
	revision         int64
	serviceBackendIP string
	quarantined      bool
	reason           string
	dest             streamDestination
}

// loadInfraOrFail builds the deny set for stream and HTTP target screening,
// turning a lookup failure into a user-facing error: screening must fail
// closed, never be skipped.
func loadInfraOrFail(ctx context.Context, db *sql.DB, logger *slog.Logger) (*streamguard.InfraTargets, error) {
	infra, err := streamguard.LoadInfraTargets(ctx, db)
	if err != nil {
		if logger != nil {
			logger.Warn("target screen: infra deny list unavailable", "err", err)
		}
		return nil, errors.New("destination screening unavailable, try again")
	}
	return infra, nil
}

// A nonempty pool replaces the primary on the listener.
func screenOwnedStreamUpstreams(ctx context.Context, db *sql.DB, infra *streamguard.InfraTargets, logger *slog.Logger, nodeID, clientID int64, backend string, upstreams []upstreamEntry) ([]upstreamEntry, error) {
	local, err := routes.StreamTargets(ctx, db, infra, nodeID, clientID)
	if err != nil {
		return nil, errors.New("destination screening unavailable, try again")
	}
	if len(upstreams) == 0 {
		return nil, local.ScreenTarget(0, backend)
	}
	return screenStreamUpstreamsWith(ctx, local, logger, upstreams)
}

// screenStreamDestination is the single write-path policy for a whole stream
// destination. Nothing may clear a quarantine without this returning nil.
func screenStreamDestination(ctx context.Context, db *sql.DB, infra *streamguard.InfraTargets, logger *slog.Logger, nodeID, clientID int64, d streamDestination) ([]upstreamEntry, error) {
	if d.UpstreamPort <= 0 || d.UpstreamPort > 65535 {
		return nil, fmt.Errorf("upstream port %d is out of range", d.UpstreamPort)
	}
	ip := net.ParseIP(d.BackendIP)
	if ip == nil {
		return nil, fmt.Errorf("backend %q is not a valid IP address", d.BackendIP)
	}
	if security.IsDangerousProxyBackend(ip) {
		return nil, errors.New("backend address is not allowed")
	}
	if err := infra.ScreenTarget(d.UpstreamPort, d.BackendIP); err != nil {
		return nil, fmt.Errorf("backend %v", err)
	}
	return screenOwnedStreamUpstreams(ctx, db, infra, logger, nodeID, clientID, d.BackendIP, d.Upstreams)
}

// loadStreamDestination reads the stored destination plus quarantine state.
func loadStreamDestination(ctx context.Context, db *sql.DB, id int64) (streamCurrent, error) {
	var c streamCurrent
	var override string
	var quarantined int
	err := db.QueryRowContext(ctx,
		`SELECT sr.caddy_node_id, sv.client_id, sr.protocol, sr.listen_port, sr.upstream_port, sv.backend_ip,
		        COALESCE(sr.backend_ip_override,''), sr.revision, COALESCE(sr.match_mode,'any'), COALESCE(sr.match_values,''),
		        CASE WHEN sr.quarantined_at IS NOT NULL THEN 1 ELSE 0 END,
		        COALESCE(sr.quarantine_reason,'')
		   FROM stream_routes sr JOIN services sv ON sv.id = sr.service_id
		  WHERE sr.id = ?`, id).Scan(
		&c.nodeID, &c.clientID, &c.protocol, &c.listenPort, &c.dest.UpstreamPort, &c.serviceBackendIP, &override,
		&c.revision, &c.matchMode, &c.matchValues, &quarantined, &c.reason)
	if err != nil {
		return c, err
	}
	c.quarantined = quarantined != 0
	c.dest.BackendIP = c.serviceBackendIP
	if override != "" {
		c.dest.BackendIP = override
	}
	rows, err := db.QueryContext(ctx,
		`SELECT address, weight FROM stream_upstreams WHERE stream_route_id = ?
		 ORDER BY sort_order ASC, id ASC`, id)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var u upstreamEntry
		if err := rows.Scan(&u.Address, &u.Weight); err != nil {
			return c, err
		}
		c.dest.Upstreams = append(c.dest.Upstreams, u)
	}
	return c, rows.Err()
}

// A narrower match on the same listener can stay after a package change.
func (u streamUpdate) checkGrant(ctx context.Context, tx *sql.Tx, id int64) error {
	if !u.Scope.Limited && u.Scope.ResellerID == 0 {
		return nil
	}
	var serviceID int64
	var port int
	var mode, values, allow, deny string
	if err := tx.QueryRowContext(ctx, //nolint:gosec // Fixed dialect lock clause.
		`SELECT service_id, listen_port, match_mode, COALESCE(match_values,''),
		        COALESCE(cidr_allow,''), COALESCE(cidr_deny,'')
		 FROM stream_routes WHERE id=?`+store.ForUpdate(), id).Scan(&serviceID, &port, &mode, &values, &allow, &deny); err != nil {
		return errors.New("stream not found")
	}
	rid, err := u.Scope.ServiceOwner(ctx, tx, serviceID)
	if err != nil {
		return err
	}
	wider := mode != "any" && (mode != u.MatchMode || (values != "" && u.MatchValues == ""))
	if mode != "any" && values != "" {
		old := parseCSVList(values)
		if normalized, err := caddyapi.NormalizeStreamMatchValues(mode, old); err == nil {
			old = normalized
		}
		for _, v := range parseCSVList(u.MatchValues) {
			if !slices.ContainsFunc(old, func(s string) bool {
				if mode == "rdp" {
					return strings.HasPrefix(strings.ToLower(v), strings.ToLower(s))
				}
				return streamHostCovers(s, v)
			}) {
				wider = true
			}
		}
	}
	if port != u.ListenPort || wider || !streamAccessCovered(allow, deny, u.CIDRAllow, u.CIDRDeny) {
		if err := reseller.RequireFeatures(ctx, tx, rid, "l4"); err != nil {
			return errors.New("stream listeners are outside your package bounds")
		}
	}
	return nil
}

// Both matchers are normalized. A wildcard covers one whole DNS label,
// never an extra level or a change to the HTTP Host trailing dot.
func streamHostCovers(old, next string) bool {
	if strings.EqualFold(old, next) {
		return true
	}
	if !strings.Contains(old, "*") || strings.Contains(next, ":") {
		return false
	}
	for {
		a, left, more := strings.Cut(old, ".")
		b, right, another := strings.Cut(next, ".")
		if more != another || (a != b && (a != "*" || b == "")) {
			return false
		}
		if !more {
			return true
		}
		old, next = left, right
	}
}

func streamAccessCovered(allow, deny, nextAllow, nextDeny string) bool {
	if nextAllow == "" {
		nextAllow = "0.0.0.0/0,::/0"
	}
	// Every added address must be denied. Previous exclusions only
	// matter where they intersect the new allow list.
	if allow != "" && !coversCIDRs(allow+","+nextDeny, nextAllow) {
		return false
	}
	if deny == "" || deny == nextDeny {
		return true
	}
	excluded := cidrCoverage(nextDeny)
	// Overlapping prefixes are nested, so their intersection is the
	// smaller prefix. Check both directions without a cross product.
	for _, pair := range [][2]string{{deny, nextAllow}, {nextAllow, deny}} {
		other := cidrCoverage(pair[1])
		for _, raw := range parseCSVList(pair[0]) {
			p, err := netip.ParsePrefix(raw)
			if err != nil || (other.contains(p) && !excluded.contains(p)) {
				return false
			}
		}
	}
	return true
}

type prefixCoverage map[netip.Prefix]bool

func cidrCoverage(outer string) prefixCoverage {
	// A true entry covers the whole prefix. A false entry records one
	// fully covered child. Each child is promoted only once, so reaching
	// the same parent again completes the pair, even with duplicate CIDRs.
	covered := make(prefixCoverage)
	for _, raw := range parseCSVList(outer) {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		p = p.Masked()
		for !covered[p] {
			covered[p] = true
			if p.Bits() == 0 {
				break
			}
			p = netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
			if _, seen := covered[p]; !seen {
				covered[p] = false
				break
			}
		}
	}

	return covered
}

func (covered prefixCoverage) contains(p netip.Prefix) bool {
	p = p.Masked()
	for !covered[p] {
		if p.Bits() == 0 {
			return false
		}
		p = netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
	}
	return true
}

func coversCIDRs(outer, inner string) bool {
	covered := cidrCoverage(outer)
	for _, raw := range parseCSVList(inner) {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !covered.contains(p) {
			return false
		}
	}
	return true
}

// Only release the exact destination and owner that passed screening.
const screenedStreamWhere = ` WHERE id = ? AND revision = ? AND caddy_node_id = ?
	AND service_id IN (SELECT id FROM services WHERE client_id = ? AND backend_ip = ?)`

// saveStreamUpdate screens the destination and writes the whole edit in one
// transaction. The quarantine columns clear only here, so an operator (or a
// tenant) cannot release a stream without a destination that passes screening.
func saveStreamUpdate(ctx context.Context, db *sql.DB, logger *slog.Logger, id int64, u streamUpdate) error {
	infra, err := loadInfraOrFail(ctx, db, logger)
	if err != nil {
		return err
	}
	upstreams, err := screenStreamDestination(ctx, db, infra, logger, u.NodeID, u.ClientID, u.Dest)
	if err != nil {
		return err
	}
	override := u.Dest.BackendIP
	if override == u.ServiceBackendIP {
		override = ""
	}
	tx, err := db.BeginTx(ctx, streamTxOptions())
	if err != nil {
		return fmt.Errorf("begin tx: %s", sanitizeErr(err))
	}
	defer rollbackTx(tx)
	if err := u.checkGrant(ctx, tx, id); err != nil {
		return err
	}
	if msg, err := lockedPortClash(ctx, tx, u.Scope, u.NodeID, u.Protocol, u.ListenPort, u.MatchMode, parseCSVList(u.MatchValues), id); err != nil {
		return fmt.Errorf("update failed: %s", sanitizeErr(err))
	} else if msg != "" {
		return errors.New(msg)
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE stream_routes
		 SET match_mode=?, match_values=?, share_key=?, lb_policy=?,
		     proxy_proto_in=?, proxy_proto_out=?, proxy_proto_trusted=?,
		     cidr_allow=?, cidr_deny=?,
		     backend_ip_override=?, upstream_port=?, listen_port=?,
		     quarantined_at=NULL, quarantine_reason=NULL,
		     revision=revision+1, updated_at=`+store.Now()+screenedStreamWhere,
		u.MatchMode, u.MatchValues, streamShareKey(u.MatchMode, u.ListenPort, parseCSVList(u.MatchValues)), u.LBPolicy,
		u.ProxyProtoIn, u.ProxyProtoOut, u.ProxyProtoTrusted,
		u.CIDRAllow, u.CIDRDeny,
		override, u.Dest.UpstreamPort, u.ListenPort, id, u.Revision, u.NodeID, u.ClientID, u.ServiceBackendIP)
	if err != nil {
		return fmt.Errorf("update failed: %s", sanitizeErr(err))
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.New("stream changed, retry")
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM stream_upstreams WHERE stream_route_id = ?", id); err != nil {
		return fmt.Errorf("upstream delete: %s", sanitizeErr(err))
	}
	if err := insertStreamUpstreams(ctx, tx, id, upstreams); err != nil {
		return fmt.Errorf("upstream insert: %s", sanitizeErr(err))
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %s", sanitizeErr(err))
	}
	return nil
}

// recheckStreamQuarantine re-runs the real screen over the stored destination.
// It never just drops the flag: a still-unsafe row keeps it and gets a fresh
// reason so the panel explains what is wrong now.
func recheckStreamQuarantine(ctx context.Context, db *sql.DB, logger *slog.Logger, id int64) (bool, string, error) {
	cur, err := loadStreamDestination(ctx, db, id)
	if err != nil {
		return false, "", errors.New("stream not found")
	}
	infra, err := loadInfraOrFail(ctx, db, logger)
	if err != nil {
		return false, "", err
	}
	_, screenErr := caddyapi.NormalizeStreamMatchValues(cur.matchMode, parseCSVList(cur.matchValues))
	if screenErr == nil {
		_, screenErr = screenStreamDestination(ctx, db, infra, logger, cur.nodeID, cur.clientID, cur.dest)
	}
	var reason sql.NullString
	if screenErr != nil {
		reason = sql.NullString{String: screenErr.Error(), Valid: true}
		if len(reason.String) > 255 {
			reason.String = reason.String[:255]
		}
	}
	// A concurrent edit or recheck owns the newer verdict.
	res, err := db.ExecContext(ctx,
		`UPDATE stream_routes SET revision = revision + 1,
		        quarantined_at = CASE WHEN ? THEN COALESCE(quarantined_at, CURRENT_TIMESTAMP) ELSE NULL END,
		        quarantine_reason = ?`+screenedStreamWhere,
		reason.Valid, reason, id, cur.revision, cur.nodeID, cur.clientID, cur.serviceBackendIP)
	if err != nil {
		return false, "", fmt.Errorf("recheck failed: %s", sanitizeErr(err))
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, "", errors.New("stream changed, retry the check")
	}
	return !reason.Valid, reason.String, nil
}

// screenStreamUpstreamsWith screens against an already-built deny set and
// returns the upstreams with hostnames pinned to a validated literal address.
func screenStreamUpstreamsWith(ctx context.Context, infra *streamguard.InfraTargets, logger *slog.Logger, upstreams []upstreamEntry) ([]upstreamEntry, error) {
	out := make([]upstreamEntry, 0, len(upstreams))
	for _, u := range upstreams {
		pinned, err := infra.ScreenAndPinAddress(ctx, u.Address)
		if err != nil {
			if errors.Is(err, routes.ErrForeignTunnel) {
				return nil, err
			}
			logger.Warn("stream upstream screen failed", "addr", u.Address, "err", err)
			return nil, fmt.Errorf("upstream %s: %v", u.Address, err)
		}
		u.Address = pinned
		out = append(out, u)
	}
	return out, nil
}

// parseUpstreamsRaw parses the multi-upstream textarea: each non-empty line is
// "host:port" or "host:port 1". Returns (entries, "") on success or
// (nil, flash message) on the first invalid line.
func parseUpstreamsRaw(raw string) ([]upstreamEntry, string) {
	if raw == "" {
		return nil, ""
	}
	lines := strings.Split(raw, "\n")
	out := make([]upstreamEntry, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Optional trailing weight field after whitespace.
		var addr string
		weight := 1
		if i := strings.LastIndexAny(line, " \t"); i >= 0 {
			addr = strings.TrimSpace(line[:i])
			w, err := strconv.Atoi(strings.TrimSpace(line[i+1:]))
			if err == nil {
				// caddy-l4 v0.1.1 has no per-upstream weight; reject rather than silently ignore.
				if w != 1 {
					return nil, "upstream weights are not supported for streams (use one line per backend): " + line
				}
			} else {
				// If the part after whitespace is not a number treat whole line as addr.
				addr = line
			}
		} else {
			addr = line
		}
		if addr == "" {
			continue
		}
		// Validate host:port so malformed dial addresses never reach the Caddy builder.
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr != nil || host == "" || port == "" {
			return nil, "invalid upstream address: " + addr
		}
		if _, err := strconv.Atoi(port); err != nil {
			return nil, "invalid upstream address: " + addr
		}
		out = append(out, upstreamEntry{Address: addr, Weight: weight})
	}
	return out, ""
}

// insertStreamUpstreams bulk-inserts upstream entries for a stream route.
func insertStreamUpstreams(ctx context.Context, db interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}, streamID int64, entries []upstreamEntry) error {
	for i, e := range entries {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO stream_upstreams (stream_route_id, address, weight, sort_order)
			 VALUES (?, ?, ?, ?)`,
			streamID, e.Address, e.Weight, i); err != nil {
			return err
		}
	}
	return nil
}
