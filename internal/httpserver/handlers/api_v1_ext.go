package handlers

// api_v1_ext.go - CRUD extensions for clients, plans, services (list/delete),
// routes (get), and node pools. All endpoints share APIKeyAuth+APIQuota
// middleware applied in server.go.

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/quota"
	"github.com/host-yt/caddy-proxy-manager/internal/reseller"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// ---- list contract -----------------------------------------------------
//
// A read that fails must never look like a short list: a Scan or iteration
// error fails the whole response (HPG-020). Pagination is opt-in and additive:
// without ?limit the caller keeps getting one complete array, and a result set
// past apiListHardCap is refused loudly instead of being silently truncated.

const (
	apiListHardCap     = 5000 // unpaginated ceiling; refused, never cut
	apiListMaxPageSize = 500
)

// apiListWindow parses ?limit / ?cursor. limit 0 means the caller asked for the
// whole list (legacy contract). cursor is a keyset on id, descending.
func apiListWindow(r *http.Request) (limit int, cursor int64, err error) {
	q := r.URL.Query()
	if v := strings.TrimSpace(q.Get("limit")); v != "" {
		limit, err = strconv.Atoi(v)
		if err != nil || limit < 1 || limit > apiListMaxPageSize {
			return 0, 0, errors.New("limit must be 1.." + strconv.Itoa(apiListMaxPageSize))
		}
	}
	if v := strings.TrimSpace(q.Get("cursor")); v != "" {
		cursor, err = strconv.ParseInt(v, 10, 64)
		if err != nil || cursor <= 0 {
			return 0, 0, errors.New("cursor must be a positive row id")
		}
	}
	return limit, cursor, nil
}

// apiListFetchCap is how many rows to ask the DB for: one past what we will
// return, so "there is more" is known without a second query.
func apiListFetchCap(limit int) int {
	if limit > 0 {
		return limit + 1
	}
	return apiListHardCap + 1
}

// apiListTruncated trims the sentinel row and reports whether more rows exist.
// With no ?limit an overflow is an error, not a page.
func apiListTruncated(w http.ResponseWriter, n, limit int) (keep int, more, ok bool) {
	if limit > 0 {
		if n > limit {
			return limit, true, true
		}
		return n, false, true
	}
	if n > apiListHardCap {
		apiErr(w, http.StatusRequestEntityTooLarge,
			"result set exceeds "+strconv.Itoa(apiListHardCap)+" rows; page it with ?limit= and ?cursor=")
		return 0, false, false
	}
	return n, false, true
}

// ---- Services (list + delete) ------------------------------------------

func (h *APIHandlers) ServicesList(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		apiErr(w, http.StatusForbidden, "admin role required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	ids, all, serr := h.apiScope(ctx, middleware.CallerFromContext(r.Context()))
	if serr != nil {
		apiErr(w, http.StatusForbidden, "scope unresolved")
		return
	}
	limit, cursor, werr := apiListWindow(r)
	if werr != nil {
		apiErr(w, http.StatusBadRequest, werr.Error())
		return
	}
	query := `SELECT id, client_id, name, backend_ip, allowed_port_start, allowed_port_end,
	        plan_id, status, COALESCE(external_reference,''), created_at
	 FROM services`
	var args []any
	var where []string
	if !all {
		// Reseller/scoped admin: only services of owned clients.
		if len(ids) == 0 {
			apiJSON(w, http.StatusOK, map[string]any{"services": []apiService{}})
			return
		}
		where = append(where, "client_id IN ("+adminMapPlaceholders(len(ids))+")")
		for _, id := range ids {
			args = append(args, id)
		}
	}
	if cursor > 0 {
		where = append(where, "id < ?")
		args = append(args, cursor)
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY id DESC LIMIT " + strconv.Itoa(apiListFetchCap(limit))
	rows, err := h.DB().QueryContext(ctx, query, args...)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()
	out := []apiService{}
	for rows.Next() {
		var s apiService
		if err := rows.Scan(&s.ID, &s.ClientID, &s.Name, &s.BackendIP,
			&s.AllowedPortStart, &s.AllowedPortEnd, &s.PlanID, &s.Status,
			&s.ExternalReference, &s.CreatedAt); err != nil {
			apiErr(w, http.StatusInternalServerError, "read failed")
			return
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		apiErr(w, http.StatusInternalServerError, "read failed")
		return
	}
	keep, more, ok := apiListTruncated(w, len(out), limit)
	if !ok {
		return
	}
	out = out[:keep]
	body := map[string]any{"services": out}
	if more {
		body["next_cursor"] = strconv.FormatInt(out[len(out)-1].ID, 10)
	}
	apiJSON(w, http.StatusOK, body)
}

func (h *APIHandlers) ServiceDelete(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		apiErr(w, http.StatusForbidden, "admin role required")
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	// Ownership: a reseller/scoped admin may only delete its own services.
	if !h.serviceInScope(ctx, w, r, id) {
		return
	}
	if h.Routes == nil {
		apiErr(w, http.StatusServiceUnavailable, "route service not ready")
		return
	}
	// The schema cascades routes and streams; the domain delete also takes them
	// off every node instead of leaving them deployed.
	if err := h.Routes.DeleteService(ctx, id); err != nil {
		if errors.Is(err, routes.ErrServiceNotFound) {
			apiErr(w, http.StatusNotFound, "not found")
			return
		}
		apiErr(w, http.StatusInternalServerError, "delete failed")
		return
	}
	uid := apiCallerID(r)
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "service.delete", Entity: "service",
		EntityID: strconv.FormatInt(id, 10),
	})
	apiJSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
}

// ---- Routes (list, get, update) ----------------------------------------

// routePolicyJSON is the optional scheme/WAF/rate-limit part of the route
// create and patch bodies (nil = omitted).
type routePolicyJSON struct {
	UpstreamScheme     *string `json:"upstream_scheme"`
	UpstreamSkipTLS    *bool   `json:"upstream_skip_tls_verify"`
	WAFEnabled         *bool   `json:"waf_enabled"`
	WAFBlocking        *bool   `json:"waf_blocking"`
	RateLimitEnabled   *bool   `json:"rate_limit_enabled"`
	RateLimitWindow    *string `json:"rate_limit_window"`
	RateLimitMaxEvents *int    `json:"rate_limit_max_events"`
	RateLimitKey       *string `json:"rate_limit_key"`
}

func (p routePolicyJSON) hasPolicy() bool {
	// Only skip-TLS=true is policy: false is the documented default a client
	// may echo back from GET without asking for anything.
	return (p.UpstreamSkipTLS != nil && *p.UpstreamSkipTLS) || p.WAFEnabled != nil || p.WAFBlocking != nil || p.RateLimitEnabled != nil ||
		p.RateLimitWindow != nil || p.RateLimitMaxEvents != nil || p.RateLimitKey != nil
}

// skipTLSAllowed mirrors the admin UI rule: disabling backend certificate
// verification opens the upstream hop to MITM, so only a super_admin key may
// turn it on. Turning it off, or omitting it, is always allowed.
func (p routePolicyJSON) skipTLSAllowed(c *middleware.APICaller) bool {
	if p.UpstreamSkipTLS == nil || !*p.UpstreamSkipTLS {
		return true
	}
	return c != nil && c.Role == "super_admin"
}

// routeReadable applies the read boundary of GET /routes/{id}: the owning
// client, or an admin whose scope covers the route. It writes the error
// response itself and returns false when access is denied.
func (h *APIHandlers) routeReadable(ctx context.Context, w http.ResponseWriter, r *http.Request, id int64) bool {
	c := middleware.CallerFromContext(r.Context())
	if c == nil {
		apiErr(w, http.StatusUnauthorized, "auth required")
		return false
	}
	if c.Role != "client" {
		return h.routeInScope(ctx, w, r, id)
	}
	clientID, lerr := clientIDForUserStrict(ctx, h.DB(), c.UserID)
	if lerr != nil {
		apiErr(w, http.StatusForbidden, "client scope unresolved")
		return false
	}
	owner, oerr := h.routeClientID(ctx, id)
	if oerr != nil {
		apiErr(w, http.StatusNotFound, "not found")
		return false
	}
	if owner != clientID {
		apiErr(w, http.StatusForbidden, "forbidden")
		return false
	}
	return true
}

// RouteAccessLogs serves GET /api/v1/routes/{id}/access-logs?limit=N, newest first.
func (h *APIHandlers) RouteAccessLogs(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if !h.routeReadable(ctx, w, r, id) {
		return
	}
	if h.AccessLogs == nil {
		apiJSON(w, http.StatusOK, map[string]any{"access_logs": []any{}})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	entries, err := h.AccessLogs.Recent(ctx, id, limit)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	type row struct {
		ID        int64  `json:"id"`
		TS        string `json:"ts"`
		Method    string `json:"method"`
		URI       string `json:"uri"`
		Status    int    `json:"status"`
		LatencyMS int    `json:"latency_ms"`
		RemoteIP  string `json:"remote_ip"`
		UserAgent string `json:"user_agent"`
	}
	out := make([]row, 0, len(entries))
	for _, e := range entries {
		out = append(out, row{e.ID, e.TS.UTC().Format(time.RFC3339Nano), e.Method, e.URI, e.Status,
			e.LatencyMS, e.RemoteIP, e.UserAgent})
	}
	apiJSON(w, http.StatusOK, map[string]any{"access_logs": out})
}

type apiRoute struct {
	ID           int64     `json:"id"`
	ServiceID    int64     `json:"service_id"`
	Domain       string    `json:"domain"`
	PathPrefix   string    `json:"path_prefix"`
	UpstreamPort int       `json:"upstream_port"`
	SSL          bool      `json:"ssl"`
	WebSocket    bool      `json:"websocket"`
	ForceHTTPS   bool      `json:"force_https"`
	Status       string    `json:"status"`
	CaddyNodeID  int64     `json:"caddy_node_id"`
	CreatedAt    time.Time `json:"created_at"`

	UpstreamScheme   string `json:"upstream_scheme"`
	UpstreamSkipTLS  bool   `json:"upstream_skip_tls_verify"`
	WAFEnabled       bool   `json:"waf_enabled"`
	WAFBlocking      bool   `json:"waf_blocking"`
	RateLimitEnabled bool   `json:"rate_limit_enabled"`
	RateLimitWindow  string `json:"rate_limit_window"`
	RateLimitMax     int    `json:"rate_limit_max_events"`
	RateLimitKey     string `json:"rate_limit_key"`
}

const routeSelectCols = `r.id, r.service_id, r.domain, COALESCE(r.path_prefix,''), r.upstream_port,
	COALESCE(r.ssl_enabled,0), COALESCE(r.websocket,0), COALESCE(r.force_https,0),
	r.status, r.caddy_node_id, r.created_at, r.upstream_scheme, COALESCE(r.upstream_skip_tls_verify,0),
	COALESCE(r.waf_enabled,0), COALESCE(r.waf_blocking,0), COALESCE(r.rate_enabled,0),
	COALESCE(r.rate_window,''), COALESCE(r.rate_max_events,0), COALESCE(r.rate_key,'')`

func scanRoute(row interface {
	Scan(...any) error
}, rt *apiRoute) error {
	return row.Scan(&rt.ID, &rt.ServiceID, &rt.Domain, &rt.PathPrefix, &rt.UpstreamPort,
		&rt.SSL, &rt.WebSocket, &rt.ForceHTTPS, &rt.Status, &rt.CaddyNodeID, &rt.CreatedAt,
		&rt.UpstreamScheme, &rt.UpstreamSkipTLS, &rt.WAFEnabled, &rt.WAFBlocking, &rt.RateLimitEnabled,
		&rt.RateLimitWindow, &rt.RateLimitMax, &rt.RateLimitKey)
}

func (h *APIHandlers) RoutesList(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	c := middleware.CallerFromContext(r.Context())
	if c == nil {
		apiErr(w, http.StatusUnauthorized, "auth required")
		return
	}

	svcIDFilter, _ := strconv.ParseInt(r.URL.Query().Get("service_id"), 10, 64)
	limit, cursor, werr := apiListWindow(r)
	if werr != nil {
		apiErr(w, http.StatusBadRequest, werr.Error())
		return
	}
	// Keyset page boundary, appended to whichever WHERE the branches below build.
	keyset := ""
	if cursor > 0 {
		keyset = " AND r.id < ?"
	}

	var (
		query string
		args  []any
	)
	if c.Role == "client" {
		clientID, err := clientIDForUserStrict(ctx, h.DB(), c.UserID)
		if err != nil {
			apiErr(w, http.StatusForbidden, "client scope unresolved")
			return
		}
		if svcIDFilter > 0 {
			query = "SELECT " + routeSelectCols + " FROM routes r JOIN services s ON s.id=r.service_id WHERE s.client_id=? AND r.service_id=?" + keyset + " ORDER BY r.id DESC"
			args = []any{clientID, svcIDFilter}
		} else {
			query = "SELECT " + routeSelectCols + " FROM routes r JOIN services s ON s.id=r.service_id WHERE s.client_id=?" + keyset + " ORDER BY r.id DESC"
			args = []any{clientID}
		}
		if cursor > 0 {
			args = append(args, cursor)
		}
	} else {
		// Admin: bare admin sees all; reseller/scoped admin is limited to routes
		// whose service belongs to an owned client.
		ids, all, serr := h.apiScope(ctx, c)
		if serr != nil {
			apiErr(w, http.StatusForbidden, "scope unresolved")
			return
		}
		base := "SELECT " + routeSelectCols + " FROM routes r"
		var where []string
		if !all {
			if len(ids) == 0 {
				apiJSON(w, http.StatusOK, map[string]any{"routes": []apiRoute{}})
				return
			}
			base += " JOIN services s ON s.id=r.service_id"
			where = append(where, "s.client_id IN ("+adminMapPlaceholders(len(ids))+")")
			for _, id := range ids {
				args = append(args, id)
			}
		}
		if svcIDFilter > 0 {
			where = append(where, "r.service_id=?")
			args = append(args, svcIDFilter)
		}
		if cursor > 0 {
			where = append(where, "r.id < ?")
			args = append(args, cursor)
		}
		if len(where) > 0 {
			base += " WHERE " + strings.Join(where, " AND ")
		}
		query = base + " ORDER BY r.id DESC"
	}

	query += " LIMIT " + strconv.Itoa(apiListFetchCap(limit))
	rows, err := h.DB().QueryContext(ctx, query, args...)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()
	out := []apiRoute{}
	for rows.Next() {
		var rt apiRoute
		if err := scanRoute(rows, &rt); err != nil {
			apiErr(w, http.StatusInternalServerError, "read failed")
			return
		}
		out = append(out, rt)
	}
	if err := rows.Err(); err != nil {
		apiErr(w, http.StatusInternalServerError, "read failed")
		return
	}
	keep, more, ok := apiListTruncated(w, len(out), limit)
	if !ok {
		return
	}
	out = out[:keep]
	body := map[string]any{"routes": out}
	if more {
		body["next_cursor"] = strconv.FormatInt(out[len(out)-1].ID, 10)
	}
	apiJSON(w, http.StatusOK, body)
}

func (h *APIHandlers) RouteGet(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	// Same read boundary as access-logs and waf-*: owner client or in-scope admin.
	if !h.routeReadable(ctx, w, r, id) {
		return
	}
	var rt apiRoute
	err := scanRoute(h.DB().QueryRowContext(ctx,
		"SELECT "+routeSelectCols+" FROM routes r WHERE r.id = ?", id), &rt)
	if errors.Is(err, sql.ErrNoRows) {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	out := struct {
		apiRoute
		Certificate *apiRouteCert `json:"certificate"`
	}{apiRoute: rt}
	if rt.SSL {
		if out.Certificate, err = routeCertificate(ctx, h.DB(), rt, time.Now()); err != nil {
			apiErr(w, http.StatusInternalServerError, "query failed")
			return
		}
	}
	apiJSON(w, http.StatusOK, out)
}

// apiRouteCert is the certificate a route actually serves, as observed by the
// panel's TLS probe (route_certs) or taken from an attached manual cert.
// ID is the hex SHA-256 fingerprint of the leaf certificate DER.
type apiRouteCert struct {
	ID        *string    `json:"id"`
	Status    string     `json:"status"` // pending | issued | failed
	ExpiresAt *time.Time `json:"expires_at"`
	LastError *string    `json:"last_error"`
}

// routeCertificate returns the certificate block for an SSL route. A manual
// cert attached to the route wins; otherwise the latest probe result; with no
// probe yet the route is pending with no id/expiry. A probe row recorded for
// another domain or node (domain edit, node move) does not count: it describes
// a certificate this route no longer serves. last_error is the generic reason
// only; the detail carries node addresses and stays on /admin/certs.
func routeCertificate(ctx context.Context, db *sql.DB, rt apiRoute, now time.Time) (*apiRouteCert, error) {
	routeID := rt.ID
	var certPEM string
	var notAfter time.Time
	err := db.QueryRowContext(ctx,
		"SELECT cert_pem, not_after FROM manual_certs WHERE route_id = ? ORDER BY not_after DESC LIMIT 1",
		routeID).Scan(&certPEM, &notAfter)
	switch {
	case err == nil:
		c := &apiRouteCert{Status: routes.CertIssued}
		na := notAfter.UTC()
		c.ExpiresAt = &na
		if blk, _ := pem.Decode([]byte(certPEM)); blk != nil {
			if leaf, perr := x509.ParseCertificate(blk.Bytes); perr == nil {
				fp := routes.CertFingerprint(leaf)
				c.ID = &fp
			}
		}
		if now.After(notAfter) {
			c.Status = routes.CertFailed
			msg := routes.ReasonManualExpired
			c.LastError = &msg
		}
		return c, nil
	case !errors.Is(err, sql.ErrNoRows):
		return nil, err
	}

	var status string
	var fp, lastErr sql.NullString
	var na sql.NullTime
	err = db.QueryRowContext(ctx,
		"SELECT status, fingerprint, not_after, reason FROM route_certs WHERE route_id = ? AND domain = ? AND node_id = ?",
		routeID, rt.Domain, rt.CaddyNodeID).Scan(&status, &fp, &na, &lastErr)
	if errors.Is(err, sql.ErrNoRows) {
		return &apiRouteCert{Status: routes.CertPending}, nil
	}
	if err != nil {
		return nil, err
	}
	c := &apiRouteCert{Status: status}
	if fp.Valid {
		c.ID = &fp.String
	}
	if na.Valid {
		t := na.Time.UTC()
		c.ExpiresAt = &t
	}
	if lastErr.Valid {
		c.LastError = &lastErr.String
	}
	return c, nil
}

func (h *APIHandlers) RouteUpdate(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		apiErr(w, http.StatusForbidden, "admin role required")
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	var in struct {
		UpstreamPort *int    `json:"upstream_port"`
		SSLEnabled   *bool   `json:"ssl_enabled"`
		WebSocket    *bool   `json:"websocket"`
		ForceHTTPS   *bool   `json:"force_https"`
		PathPrefix   *string `json:"path_prefix"`
		routePolicyJSON
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if in.UpstreamPort != nil && (*in.UpstreamPort < 1 || *in.UpstreamPort > 65535) {
		apiErr(w, http.StatusBadRequest, "upstream_port out of range")
		return
	}
	if in.PathPrefix != nil && len(*in.PathPrefix) > 100 {
		apiErr(w, http.StatusBadRequest, "path_prefix max 100 chars")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	owner, err := h.routeClientID(ctx, id)
	if err != nil {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	if !h.apiAllowClient(ctx, middleware.CallerFromContext(r.Context()), owner) {
		apiErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if !in.skipTLSAllowed(middleware.CallerFromContext(r.Context())) {
		// Echoing back a value a super_admin already set (read-modify-write)
		// changes nothing and stays allowed; turning it on does not.
		var cur bool
		if err := h.DB().QueryRowContext(ctx,
			"SELECT COALESCE(upstream_skip_tls_verify,0) FROM routes WHERE id = ?", id).Scan(&cur); err != nil || !cur {
			apiErr(w, http.StatusForbidden, "upstream_skip_tls_verify=true requires a super_admin key")
			return
		}
		// The echo changes nothing, so do not write it: a write would race a
		// super_admin turning the flag off after the read above.
		in.UpstreamSkipTLS = nil
	}
	if h.Routes == nil {
		apiErr(w, http.StatusServiceUnavailable, "route service not ready")
		return
	}
	// One command validates the full resulting state against the current plan,
	// so the API can no longer move a route somewhere create would refuse.
	scope, err := h.apiFeatureScope(ctx, middleware.CallerFromContext(r.Context()))
	if err != nil {
		apiErr(w, http.StatusForbidden, "scope unresolved")
		return
	}
	// Bind a scoped key to the client authorized above through the service lock.
	if !scope.Limited {
		owner = 0
	}
	changed, err := h.Routes.UpdateRoute(ctx, owner, id, routes.UpdateInput{
		Scope: scope, UpstreamPort: in.UpstreamPort, PathPrefix: in.PathPrefix,
		SSL: in.SSLEnabled, WebSocket: in.WebSocket, ForceHTTPS: in.ForceHTTPS,
		UpstreamScheme: in.UpstreamScheme, UpstreamSkipTLSVerify: in.UpstreamSkipTLS, WAFEnabled: in.WAFEnabled, WAFBlocking: in.WAFBlocking,
		RateEnabled: in.RateLimitEnabled, RateWindow: in.RateLimitWindow,
		RateMaxEvents: in.RateLimitMaxEvents, RateKey: in.RateLimitKey,
	})
	if err != nil {
		apiRouteUpdateErr(w, err)
		return
	}
	if !changed {
		// Nothing to write on an existing, authorized route: a success.
		apiJSON(w, http.StatusOK, map[string]any{"id": id, "updated": false, "resync_required": false})
		return
	}
	uid := apiCallerID(r)
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "route.updated", Entity: "route",
		EntityID: strconv.FormatInt(id, 10),
	})
	apiJSON(w, http.StatusOK, map[string]any{"id": id, "updated": true, "resync_required": true})
}

// apiRouteUpdateErr keeps the three outcomes apart: the record is missing, a
// security condition refused the new state, or the new state is not one this
// plan allows.
func apiRouteUpdateErr(w http.ResponseWriter, err error) {
	switch {
	case errors.As(err, &reseller.ErrPlanBounds{}):
		apiErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, routes.ErrRouteNotFound):
		apiErr(w, http.StatusNotFound, "not found")
	case errors.Is(err, routes.ErrDomainTaken):
		apiErr(w, http.StatusConflict, "domain already mapped")
	case errors.Is(err, routes.ErrServiceChanged):
		apiErr(w, http.StatusConflict, "upstream changed, retry")
	case errors.Is(err, routes.ErrMTLSNeedsTLS):
		apiErr(w, http.StatusBadRequest, "cannot disable ssl_enabled while require_client_cert is set")
	case errors.Is(err, routes.ErrServiceNotYours):
		apiErr(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, routes.ErrPortOutOfRange), errors.Is(err, routes.ErrPortInUse),
		errors.Is(err, routes.ErrPathNotInPlan), errors.Is(err, routes.ErrSSLNotInPlan),
		errors.Is(err, routes.ErrWebSocketNotInPlan), errors.Is(err, routes.ErrUnsafePlaceholder),
		errors.Is(err, routes.ErrInvalidDomain), errors.Is(err, routes.ErrInvalidRouteField):
		apiErr(w, http.StatusBadRequest, err.Error())
	default:
		apiErr(w, http.StatusInternalServerError, "update failed")
	}
}

// ---- Plans CRUD --------------------------------------------------------

type apiPlan struct {
	ID                 int64     `json:"id"`
	Name               string    `json:"name"`
	Kind               string    `json:"kind"`
	MaxDomains         int       `json:"max_domains"`
	MaxPorts           int       `json:"max_ports"`
	SSLEnabled         bool      `json:"ssl_enabled"`
	PathRoutingEnabled bool      `json:"path_routing_enabled"`
	WildcardEnabled    bool      `json:"wildcard_enabled"`
	WebsocketEnabled   bool      `json:"websocket_enabled"`
	ExternalProxy      bool      `json:"external_proxy_enabled"`
	AllowEgressIP      bool      `json:"allow_egress_ip"`
	RateLimitRPM       *int      `json:"rate_limit_rpm"`
	WGKeyRotationDays  *int      `json:"wg_key_rotation_days"`
	NodeGroupID        int64     `json:"node_group_id"`
	CreatedAt          time.Time `json:"created_at"`
}

func scanPlan(rows *sql.Rows) (apiPlan, error) {
	var p apiPlan
	var rl, wgDays sql.NullInt32
	err := rows.Scan(
		&p.ID, &p.Name, &p.Kind, &p.MaxDomains, &p.MaxPorts,
		&p.SSLEnabled, &p.PathRoutingEnabled, &p.WildcardEnabled,
		&p.WebsocketEnabled, &p.ExternalProxy, &p.AllowEgressIP,
		&rl, &wgDays, &p.NodeGroupID, &p.CreatedAt,
	)
	if rl.Valid {
		v := int(rl.Int32)
		p.RateLimitRPM = &v
	}
	if wgDays.Valid {
		v := int(wgDays.Int32)
		p.WGKeyRotationDays = &v
	}
	return p, err
}

const planSelectCols = `id, name, kind, max_domains, max_ports, ssl_enabled,
	path_routing_enabled, wildcard_enabled, websocket_enabled,
	external_proxy_enabled, COALESCE(allow_egress_ip,0),
	rate_limit_rpm, wg_key_rotation_days, node_group_id, created_at`

func (h *APIHandlers) PlansList(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	rows, err := h.DB().QueryContext(ctx,
		"SELECT "+planSelectCols+" FROM plans ORDER BY id DESC")
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()
	out := []apiPlan{}
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			apiErr(w, http.StatusInternalServerError, "read failed")
			return
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		apiErr(w, http.StatusInternalServerError, "read failed")
		return
	}
	apiJSON(w, http.StatusOK, map[string]any{"plans": out})
}

func (h *APIHandlers) PlanGet(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	rows, err := h.DB().QueryContext(ctx,
		"SELECT "+planSelectCols+" FROM plans WHERE id = ? LIMIT 1", id)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()
	if !rows.Next() {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	p, err := scanPlan(rows)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "scan failed")
		return
	}
	apiJSON(w, http.StatusOK, p)
}

func (h *APIHandlers) PlanCreate(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	var in struct {
		Name               string `json:"name"`
		Kind               string `json:"kind"`
		MaxDomains         int    `json:"max_domains"`
		MaxPorts           int    `json:"max_ports"`
		NodeGroupID        int64  `json:"node_group_id"`
		SSLEnabled         *bool  `json:"ssl_enabled"`
		PathRoutingEnabled bool   `json:"path_routing_enabled"`
		WildcardEnabled    bool   `json:"wildcard_enabled"`
		WebsocketEnabled   *bool  `json:"websocket_enabled"`
		ExternalProxy      bool   `json:"external_proxy_enabled"`
		AllowEgressIP      bool   `json:"allow_egress_ip"`
		RateLimitRPM       int    `json:"rate_limit_rpm"`
		WGKeyRotationDays  int    `json:"wg_key_rotation_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if in.Name == "" || in.MaxDomains <= 0 || in.MaxPorts <= 0 || in.NodeGroupID == 0 {
		apiErr(w, http.StatusBadRequest, "name, max_domains, max_ports, node_group_id required")
		return
	}
	if in.Kind != "npm" {
		in.Kind = "restricted"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var rl, wgDays sql.NullInt32
	if in.RateLimitRPM > 0 {
		rl = sql.NullInt32{Int32: int32(in.RateLimitRPM), Valid: true}
	}
	if in.WGKeyRotationDays > 0 {
		wgDays = sql.NullInt32{Int32: int32(in.WGKeyRotationDays), Valid: true}
	}
	res, err := h.DB().ExecContext(ctx,
		`INSERT INTO plans (name, kind, max_domains, max_ports, ssl_enabled,
		   path_routing_enabled, wildcard_enabled, websocket_enabled,
		   external_proxy_enabled, allow_egress_ip, rate_limit_rpm, wg_key_rotation_days, node_group_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.Name, in.Kind, in.MaxDomains, in.MaxPorts, boolOr(in.SSLEnabled, true), // omitted = schema default
		in.PathRoutingEnabled, in.WildcardEnabled, boolOr(in.WebsocketEnabled, true),
		in.ExternalProxy, in.AllowEgressIP, rl, wgDays, in.NodeGroupID,
	)
	if err != nil {
		if strings.Contains(err.Error(), "Duplicate entry") {
			apiErr(w, http.StatusConflict, "plan name already exists")
			return
		}
		apiErr(w, http.StatusInternalServerError, "insert failed")
		return
	}
	id, _ := res.LastInsertId()
	uid := apiCallerID(r)
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "plan.create", Entity: "plan",
		EntityID: strconv.FormatInt(id, 10), Meta: map[string]any{"name": in.Name},
	})
	apiJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (h *APIHandlers) PlanUpdate(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	var in struct {
		Name               *string `json:"name"`
		Kind               *string `json:"kind"`
		MaxDomains         *int    `json:"max_domains"`
		MaxPorts           *int    `json:"max_ports"`
		NodeGroupID        *int64  `json:"node_group_id"`
		SSLEnabled         *bool   `json:"ssl_enabled"`
		PathRoutingEnabled *bool   `json:"path_routing_enabled"`
		WildcardEnabled    *bool   `json:"wildcard_enabled"`
		WebsocketEnabled   *bool   `json:"websocket_enabled"`
		ExternalProxy      *bool   `json:"external_proxy_enabled"`
		AllowEgressIP      *bool   `json:"allow_egress_ip"`
		RateLimitRPM       *int    `json:"rate_limit_rpm"`
		WGKeyRotationDays  *int    `json:"wg_key_rotation_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	parts := []string{}
	args := []any{}
	if in.Name != nil {
		parts = append(parts, "name=?")
		args = append(args, *in.Name)
	}
	if in.Kind != nil {
		k := *in.Kind
		if k != "npm" {
			k = "restricted"
		}
		parts = append(parts, "kind=?")
		args = append(args, k)
	}
	if in.MaxDomains != nil {
		parts = append(parts, "max_domains=?")
		args = append(args, *in.MaxDomains)
	}
	if in.MaxPorts != nil {
		parts = append(parts, "max_ports=?")
		args = append(args, *in.MaxPorts)
	}
	if in.NodeGroupID != nil {
		parts = append(parts, "node_group_id=?")
		args = append(args, *in.NodeGroupID)
	}
	if in.SSLEnabled != nil {
		parts = append(parts, "ssl_enabled=?")
		args = append(args, *in.SSLEnabled)
	}
	if in.PathRoutingEnabled != nil {
		parts = append(parts, "path_routing_enabled=?")
		args = append(args, *in.PathRoutingEnabled)
	}
	if in.WildcardEnabled != nil {
		parts = append(parts, "wildcard_enabled=?")
		args = append(args, *in.WildcardEnabled)
	}
	if in.WebsocketEnabled != nil {
		parts = append(parts, "websocket_enabled=?")
		args = append(args, *in.WebsocketEnabled)
	}
	if in.ExternalProxy != nil {
		parts = append(parts, "external_proxy_enabled=?")
		args = append(args, *in.ExternalProxy)
	}
	if in.AllowEgressIP != nil {
		parts = append(parts, "allow_egress_ip=?")
		args = append(args, *in.AllowEgressIP)
	}
	if in.RateLimitRPM != nil {
		if *in.RateLimitRPM > 0 {
			parts = append(parts, "rate_limit_rpm=?")
			args = append(args, *in.RateLimitRPM)
		} else {
			parts = append(parts, "rate_limit_rpm=NULL")
		}
	}
	if in.WGKeyRotationDays != nil {
		if *in.WGKeyRotationDays > 0 {
			parts = append(parts, "wg_key_rotation_days=?")
			args = append(args, *in.WGKeyRotationDays)
		} else {
			parts = append(parts, "wg_key_rotation_days=NULL")
		}
	}
	if len(parts) == 0 {
		apiJSON(w, http.StatusOK, map[string]any{"id": id, "updated": false})
		return
	}
	args = append(args, id)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	db := h.DB()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "tx begin failed")
		return
	}
	defer rollbackTx(tx)
	changes, err := quota.LockPlanChanges(ctx, tx, id)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "plan quota check failed")
		return
	}
	res, err := tx.ExecContext(ctx,
		"UPDATE plans SET "+strings.Join(parts, ", ")+" WHERE id = ?", args...)
	if err != nil {
		if strings.Contains(err.Error(), "Duplicate entry") {
			apiErr(w, http.StatusConflict, "plan name already exists")
			return
		}
		apiErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	if ok, err := store.Matched(ctx, tx, res, "plans", id); err != nil {
		apiErr(w, http.StatusInternalServerError, "update failed")
		return
	} else if !ok {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	if err := changes.Check(ctx, tx); err != nil {
		if errors.Is(err, quota.ErrDomainQuota) {
			apiErr(w, http.StatusForbidden, err.Error())
		} else {
			apiErr(w, http.StatusInternalServerError, "plan quota check failed")
		}
		return
	}
	if err := tx.Commit(); err != nil {
		apiErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	uid := apiCallerID(r)
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "plan.update", Entity: "plan",
		EntityID: strconv.FormatInt(id, 10),
	})
	apiJSON(w, http.StatusOK, map[string]any{"id": id, "updated": true})
}

func (h *APIHandlers) PlanDelete(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	res, err := h.DB().ExecContext(ctx, "DELETE FROM plans WHERE id = ?", id)
	if err != nil {
		if strings.Contains(err.Error(), "foreign key") {
			apiErr(w, http.StatusConflict, "plan is in use by a service")
			return
		}
		apiErr(w, http.StatusInternalServerError, "delete failed")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	uid := apiCallerID(r)
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "plan.delete", Entity: "plan",
		EntityID: strconv.FormatInt(id, 10),
	})
	apiJSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
}

// ---- Clients CRUD -------------------------------------------------------

type apiClient struct {
	ID            int64     `json:"id"`
	UserID        int64     `json:"user_id"`
	DisplayName   string    `json:"display_name"`
	Email         string    `json:"email"`
	ExternalRef   string    `json:"external_ref,omitempty"`
	AIChatEnabled bool      `json:"ai_chat_enabled"`
	CreatedAt     time.Time `json:"created_at"`
}

func (h *APIHandlers) ClientsList(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		apiErr(w, http.StatusForbidden, "admin role required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	ids, all, serr := h.apiScope(ctx, middleware.CallerFromContext(r.Context()))
	if serr != nil {
		apiErr(w, http.StatusForbidden, "scope unresolved")
		return
	}
	query := `SELECT c.id, c.user_id, COALESCE(c.display_name,''), u.email,
	        COALESCE(c.external_ref,''), c.ai_chat_enabled, c.created_at
	 FROM clients c JOIN users u ON u.id=c.user_id`
	var args []any
	if !all {
		// Reseller/scoped admin: only owned clients.
		if len(ids) == 0 {
			apiJSON(w, http.StatusOK, map[string]any{"clients": []apiClient{}})
			return
		}
		query += " WHERE c.id IN (" + adminMapPlaceholders(len(ids)) + ")"
		for _, id := range ids {
			args = append(args, id)
		}
	}
	query += " ORDER BY c.id DESC"
	rows, err := h.DB().QueryContext(ctx, query, args...)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()
	out := []apiClient{}
	for rows.Next() {
		var c apiClient
		if err := rows.Scan(&c.ID, &c.UserID, &c.DisplayName, &c.Email,
			&c.ExternalRef, &c.AIChatEnabled, &c.CreatedAt); err != nil {
			apiErr(w, http.StatusInternalServerError, "read failed")
			return
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		apiErr(w, http.StatusInternalServerError, "read failed")
		return
	}
	apiJSON(w, http.StatusOK, map[string]any{"clients": out})
}

func (h *APIHandlers) ClientGet(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		apiErr(w, http.StatusForbidden, "admin role required")
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var c apiClient
	err := h.DB().QueryRowContext(ctx,
		`SELECT c.id, c.user_id, COALESCE(c.display_name,''), u.email,
		        COALESCE(c.external_ref,''), c.ai_chat_enabled, c.created_at
		 FROM clients c JOIN users u ON u.id=c.user_id WHERE c.id=?`, id,
	).Scan(&c.ID, &c.UserID, &c.DisplayName, &c.Email, &c.ExternalRef, &c.AIChatEnabled, &c.CreatedAt)
	if err == sql.ErrNoRows {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	if !h.apiAllowClient(ctx, middleware.CallerFromContext(r.Context()), c.ID) {
		apiErr(w, http.StatusForbidden, "forbidden")
		return
	}
	apiJSON(w, http.StatusOK, c)
}

func (h *APIHandlers) ClientCreate(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		apiErr(w, http.StatusForbidden, "admin role required")
		return
	}
	var in struct {
		Email       string `json:"email"`
		Name        string `json:"name"`
		Password    string `json:"password"`
		ExternalRef string `json:"external_ref"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	in.Name = strings.TrimSpace(in.Name)
	if in.Email == "" || in.Name == "" {
		apiErr(w, http.StatusBadRequest, "email and name required")
		return
	}
	// Require at least 12-char password; callers may use a generated value.
	if len(in.Password) < 12 {
		apiErr(w, http.StatusBadRequest, "password must be >= 12 characters")
		return
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "hash failed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	// Scope: an unrestricted admin creates a platform-direct client; a reseller-
	// admin creates one owned by their reseller; a client-scoped admin is denied.
	caller := middleware.CallerFromContext(r.Context())
	_, all, serr := h.apiScope(ctx, caller)
	if serr != nil {
		apiErr(w, http.StatusForbidden, "scope unresolved")
		return
	}
	var resellerCol any
	if !all {
		var rid sql.NullInt64
		if err := h.DB().QueryRowContext(ctx, "SELECT reseller_id FROM users WHERE id=?", caller.UserID).Scan(&rid); err != nil || !rid.Valid {
			apiErr(w, http.StatusForbidden, "client provisioning requires a global or reseller admin key")
			return
		}
		resellerCol = rid.Int64
	}
	tx, err := h.DB().BeginTx(ctx, nil)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "tx begin failed")
		return
	}
	defer tx.Rollback() //nolint:errcheck
	// Reseller aggregate quota: cap the number of clients.
	if rid, ok := resellerCol.(int64); ok {
		if qerr := h.Quota.CanCreateClient(ctx, tx, rid); qerr != nil {
			h.Logger.Warn("client quota check failed", "err", qerr)
			apiErr(w, http.StatusForbidden, "client quota reached or check failed")
			return
		}
	}

	res, err := tx.ExecContext(ctx,
		"INSERT INTO users (email, password_hash, password_set, role, full_name, is_active) VALUES (?, ?, 1, 'client', ?, 1)",
		in.Email, hash, in.Name)
	if err != nil {
		if strings.Contains(err.Error(), "Duplicate entry") {
			apiErr(w, http.StatusConflict, "email already exists")
			return
		}
		apiErr(w, http.StatusInternalServerError, "user insert failed")
		return
	}
	userID, err := res.LastInsertId()
	if err != nil || userID <= 0 {
		apiErr(w, http.StatusInternalServerError, "user id unavailable")
		return
	}
	var extRef sql.NullString
	if in.ExternalRef != "" {
		extRef = sql.NullString{String: in.ExternalRef, Valid: true}
	}
	res, err = tx.ExecContext(ctx,
		"INSERT INTO clients (user_id, display_name, external_ref, reseller_id) VALUES (?, ?, ?, ?)",
		userID, in.Name, extRef, resellerCol)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "client insert failed")
		return
	}
	clientID, err := res.LastInsertId()
	if err != nil || clientID <= 0 {
		apiErr(w, http.StatusInternalServerError, "client id unavailable")
		return
	}
	if err := tx.Commit(); err != nil {
		apiErr(w, http.StatusInternalServerError, "commit failed")
		return
	}
	uid := apiCallerID(r)
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "client.create", Entity: "client",
		EntityID: strconv.FormatInt(userID, 10), Meta: map[string]any{"email": in.Email},
	})
	// Return both IDs so callers can reference either record.
	apiJSON(w, http.StatusCreated, map[string]any{"id": clientID, "user_id": userID})
}

// errStaffClientLogin: staff self-provisioning (ensureAdminClient) links a
// client row to an admin login for resource ownership only. Client
// management must never rename, re-email or delete that login.
var errStaffClientLogin = errors.New("client is linked to a staff login; manage it as a user")

// clientLoginUserID returns the login behind a client record, refusing any
// login whose role is not client. The user id is returned with
// errStaffClientLogin too, so a caller may still edit the client's own row.
// Shared by the v1 API and the panel (ClientsUpdate/Delete/Bulk).
func clientLoginUserID(ctx context.Context, db rowQuerier, clientID int64) (int64, error) {
	userID, _, err := clientLogin(ctx, db, clientID)
	return userID, err
}

func clientLogin(ctx context.Context, db rowQuerier, clientID int64) (int64, string, error) {
	var userID int64
	var role, email string
	err := db.QueryRowContext(ctx,
		"SELECT u.id, u.role, u.email FROM clients c JOIN users u ON u.id = c.user_id WHERE c.id = ?", clientID,
	).Scan(&userID, &role, &email)
	if err == nil && role != "client" {
		err = errStaffClientLogin
	}
	return userID, email, err
}

func (h *APIHandlers) ClientUpdate(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		apiErr(w, http.StatusForbidden, "admin role required")
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	var in struct {
		Name          *string `json:"name"`
		Email         *string `json:"email"`
		ExternalRef   *string `json:"external_ref"`
		AIChatEnabled *bool   `json:"ai_chat_enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	caller := middleware.CallerFromContext(r.Context())
	if (caller.Role == "reseller" && h.AdminScope == nil) || !h.apiAllowClient(ctx, caller, id) {
		apiErr(w, http.StatusForbidden, "forbidden")
		return
	}

	userID, err := clientLoginUserID(ctx, h.DB(), id)
	if errors.Is(err, errStaffClientLogin) {
		apiErr(w, http.StatusForbidden, err.Error())
		return
	}
	if err != nil {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}

	tx, err := h.DB().BeginTx(ctx, nil)
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "tx begin failed")
		return
	}
	defer rollbackLoginTx(tx, h.Logger)

	var newEpoch int64
	if in.Email != nil || in.Name != nil {
		// Load current values FIRST so a partial update (e.g. name-only) does not
		// deref a nil pointer or blank the other column on a stale read.
		var email, name, oldEmail string
		//nolint:gosec // ForUpdate adds only the dialect's fixed locking clause.
		if err := tx.QueryRowContext(ctx,
			"SELECT email, COALESCE(full_name,'') FROM users WHERE id=? AND role='client'"+store.ForUpdate(), userID,
		).Scan(&email, &name); err != nil {
			apiErr(w, http.StatusInternalServerError, "user fetch failed")
			return
		}
		oldEmail = email
		if in.Email != nil {
			email = strings.ToLower(strings.TrimSpace(*in.Email))
		}
		if in.Name != nil {
			name = strings.TrimSpace(*in.Name)
		}
		if _, err := tx.ExecContext(ctx,
			"UPDATE users SET email=?, full_name=? WHERE id=? AND role='client'", email, name, userID,
		); err != nil {
			if strings.Contains(err.Error(), "Duplicate entry") {
				apiErr(w, http.StatusConflict, "email already exists")
				return
			}
			apiErr(w, http.StatusInternalServerError, "user update failed")
			return
		}
		// A changed address voids sessions and any pending verification link
		// sent to the old one (activation requires auth_epoch = 0).
		if email != oldEmail {
			ep, err := auth.ChangeEmailEpochTx(ctx, tx, userID)
			if err != nil {
				apiErr(w, http.StatusInternalServerError, "user update failed")
				return
			}
			newEpoch = ep
		}
	}
	if in.ExternalRef != nil {
		var extRef sql.NullString
		if *in.ExternalRef != "" {
			extRef = sql.NullString{String: *in.ExternalRef, Valid: true}
		}
		if in.Name != nil {
			if _, err := tx.ExecContext(ctx,
				"UPDATE clients SET display_name=?, external_ref=? WHERE id=?",
				*in.Name, extRef, id); err != nil {
				apiErr(w, http.StatusInternalServerError, "client update failed")
				return
			}
		} else {
			if _, err := tx.ExecContext(ctx,
				"UPDATE clients SET external_ref=? WHERE id=?", extRef, id); err != nil {
				apiErr(w, http.StatusInternalServerError, "client update failed")
				return
			}
		}
	} else if in.Name != nil {
		if _, err := tx.ExecContext(ctx,
			"UPDATE clients SET display_name=? WHERE id=?", *in.Name, id); err != nil {
			apiErr(w, http.StatusInternalServerError, "client update failed")
			return
		}
	}
	if in.AIChatEnabled != nil {
		if _, err := tx.ExecContext(ctx, "UPDATE clients SET ai_chat_enabled=? WHERE id=?", *in.AIChatEnabled, id); err != nil {
			apiErr(w, http.StatusInternalServerError, "client update failed")
			return
		}
	}
	if err := tx.Commit(); err != nil {
		apiErr(w, http.StatusInternalServerError, "commit failed")
		return
	}
	if newEpoch != 0 && h.Sessions != nil {
		h.Sessions.PublishEpoch(ctx, userID, newEpoch)
	}
	uid := apiCallerID(r)
	if in.Email != nil {
		h.Sessions.InvalidateUserOTPs(ctx, h.DB(), userID)
	}
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "client.update", Entity: "client",
		EntityID: strconv.FormatInt(id, 10),
	})
	apiJSON(w, http.StatusOK, map[string]any{"id": id, "updated": true})
}

func (h *APIHandlers) ClientDelete(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		apiErr(w, http.StatusForbidden, "admin role required")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), userDeleteTimeout)
	defer cancel()

	userID, email, err := clientLogin(ctx, h.DB(), id)
	// Scoped delete: a reseller-admin may remove only its own reseller's client,
	// symmetric with ClientCreate/ClientGet. Unrestricted admins pass through.
	if !h.apiAllowClient(ctx, middleware.CallerFromContext(r.Context()), id) {
		apiErr(w, http.StatusForbidden, "forbidden")
		return
	}

	if errors.Is(err, errStaffClientLogin) {
		apiErr(w, http.StatusForbidden, err.Error())
		return
	}
	if err != nil {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	if err := h.Routes.DeleteClient(ctx, id, userID, email); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			apiErr(w, http.StatusForbidden, errStaffClientLogin.Error())
			return
		}
		if strings.Contains(err.Error(), "foreign key") {
			apiErr(w, http.StatusConflict, "client has active services")
			return
		}
		apiErr(w, http.StatusInternalServerError, "delete failed")
		return
	}
	purgeDeletedLogin(ctx, h.Sessions, h.Logger, userID)
	uid := apiCallerID(r)
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "client.delete", Entity: "client",
		EntityID: strconv.FormatInt(id, 10),
	})
	apiJSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
}

// ---- Node Pools (node_groups) CRUD -------------------------------------

type apiNodePool struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Mode      string    `json:"mode"`
	CreatedAt time.Time `json:"created_at"`
}

func (h *APIHandlers) NodePoolsList(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	rows, err := h.DB().QueryContext(ctx,
		"SELECT id, name, mode, created_at FROM node_groups ORDER BY id ASC")
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()
	out := []apiNodePool{}
	for rows.Next() {
		var p apiNodePool
		if err := rows.Scan(&p.ID, &p.Name, &p.Mode, &p.CreatedAt); err != nil {
			apiErr(w, http.StatusInternalServerError, "read failed")
			return
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		apiErr(w, http.StatusInternalServerError, "read failed")
		return
	}
	apiJSON(w, http.StatusOK, map[string]any{"node_pools": out})
}

func (h *APIHandlers) NodePoolGet(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var p apiNodePool
	err := h.DB().QueryRowContext(ctx,
		"SELECT id, name, mode, created_at FROM node_groups WHERE id=?", id,
	).Scan(&p.ID, &p.Name, &p.Mode, &p.CreatedAt)
	if err == sql.ErrNoRows {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	apiJSON(w, http.StatusOK, p)
}

func (h *APIHandlers) NodePoolCreate(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	var in struct {
		Name string `json:"name"`
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		apiErr(w, http.StatusBadRequest, "name required")
		return
	}
	switch in.Mode {
	case "active_active", "failover":
		// valid
	default:
		in.Mode = "single"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	res, err := h.DB().ExecContext(ctx,
		"INSERT INTO node_groups (name, mode) VALUES (?, ?)", in.Name, in.Mode)
	if err != nil {
		if strings.Contains(err.Error(), "Duplicate entry") {
			apiErr(w, http.StatusConflict, "pool name already exists")
			return
		}
		apiErr(w, http.StatusInternalServerError, "insert failed")
		return
	}
	id, _ := res.LastInsertId()
	uid := apiCallerID(r)
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "node_pool.create", Entity: "node_pool",
		EntityID: strconv.FormatInt(id, 10), Meta: map[string]any{"name": in.Name},
	})
	apiJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (h *APIHandlers) NodePoolUpdate(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	var in struct {
		Name *string `json:"name"`
		Mode *string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	parts := []string{}
	args := []any{}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" {
			apiErr(w, http.StatusBadRequest, "name required")
			return
		}
		parts = append(parts, "name=?")
		args = append(args, name)
	}
	if in.Mode != nil {
		m := *in.Mode
		switch m {
		case "active_active", "failover", "single":
			// valid
		default:
			m = "single"
		}
		parts = append(parts, "mode=?")
		args = append(args, m)
	}
	if len(parts) == 0 {
		apiJSON(w, http.StatusOK, map[string]any{"id": id, "updated": false})
		return
	}
	args = append(args, id)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	res, err := h.DB().ExecContext(ctx,
		"UPDATE node_groups SET "+strings.Join(parts, ", ")+" WHERE id=?", args...)
	if err != nil {
		if strings.Contains(err.Error(), "Duplicate entry") {
			apiErr(w, http.StatusConflict, "pool name already exists")
			return
		}
		apiErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	if ok, err := store.Matched(ctx, h.DB(), res, "node_groups", id); err != nil {
		apiErr(w, http.StatusInternalServerError, "update failed")
		return
	} else if !ok {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	uid := apiCallerID(r)
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "node_pool.update", Entity: "node_pool",
		EntityID: strconv.FormatInt(id, 10),
	})
	apiJSON(w, http.StatusOK, map[string]any{"id": id, "updated": true})
}

func (h *APIHandlers) NodePoolDelete(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	res, err := h.DB().ExecContext(ctx, "DELETE FROM node_groups WHERE id=?", id)
	if err != nil {
		if strings.Contains(err.Error(), "foreign key") {
			apiErr(w, http.StatusConflict, "pool is used by plans or nodes")
			return
		}
		apiErr(w, http.StatusInternalServerError, "delete failed")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	uid := apiCallerID(r)
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "node_pool.delete", Entity: "node_pool",
		EntityID: strconv.FormatInt(id, 10),
	})
	apiJSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
}

// ---- Nodes (get/update/delete) -----------------------------------------

type apiNode struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	APIURL         string  `json:"api_url"`
	PublicHostname string  `json:"public_hostname"`
	PublicIP       string  `json:"public_ip"`
	NodeGroupID    int64   `json:"node_group_id"`
	MaxRoutes      int     `json:"max_routes"`
	CurrentRoutes  int     `json:"current_routes"`
	Priority       int     `json:"priority"`
	Enabled        bool    `json:"is_enabled"`
	Health         string  `json:"health_status"`
	HasWAF         bool    `json:"has_waf"`
	HasL4          bool    `json:"has_l4"`
	HasGeoIP       bool    `json:"has_geoip"`
	CaddyVersion   *string `json:"caddy_version,omitempty"`
	LastRTTMs      *int32  `json:"last_rtt_ms,omitempty"`
}

func (h *APIHandlers) NodeGet(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	var n apiNode
	var pubHostname, pubIP sql.NullString
	var caddyVer sql.NullString
	var rtt sql.NullInt32
	err := h.DB().QueryRowContext(ctx,
		`SELECT id, name, api_url, COALESCE(public_hostname,''), COALESCE(public_ip,''),
		        node_group_id, max_routes, current_routes, priority, is_enabled, health_status,
		        COALESCE(has_waf,0), COALESCE(has_l4,0), COALESCE(has_geoip,0), caddy_version, last_rtt_ms
		 FROM caddy_nodes WHERE id=?`, id,
	).Scan(&n.ID, &n.Name, &n.APIURL, &pubHostname, &pubIP,
		&n.NodeGroupID, &n.MaxRoutes, &n.CurrentRoutes, &n.Priority, &n.Enabled, &n.Health,
		&n.HasWAF, &n.HasL4, &n.HasGeoIP, &caddyVer, &rtt)
	_ = pubHostname
	_ = pubIP
	if err == sql.ErrNoRows {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	if caddyVer.Valid {
		n.CaddyVersion = &caddyVer.String
	}
	if rtt.Valid {
		n.LastRTTMs = &rtt.Int32
	}
	apiJSON(w, http.StatusOK, n)
}

func (h *APIHandlers) NodeUpdate(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	var in struct {
		Name      *string `json:"name"`
		IsEnabled *bool   `json:"is_enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	parts := []string{}
	args := []any{}
	if in.Name != nil {
		if !security.ValidNodeName(*in.Name) {
			apiErr(w, http.StatusBadRequest, "name must be 1-63 chars of letters, digits, dot, dash or underscore and start alphanumeric")
			return
		}
		parts = append(parts, "name=?")
		args = append(args, *in.Name)
	}
	if in.IsEnabled != nil {
		parts = append(parts, "is_enabled=?")
		args = append(args, *in.IsEnabled)
	}
	if len(parts) == 0 {
		apiJSON(w, http.StatusOK, map[string]any{"id": id, "updated": false})
		return
	}
	args = append(args, id)
	where := " WHERE id=?"
	enabling := in.IsEnabled != nil && *in.IsEnabled
	if enabling {
		// Enabling requires approval; the whole update is refused otherwise.
		where += " AND approved_at IS NOT NULL"
	} else if in.IsEnabled != nil {
		where += " AND is_draining = 0"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	res, err := h.DB().ExecContext(ctx,
		"UPDATE caddy_nodes SET "+strings.Join(parts, ", ")+where, args...)
	if err != nil {
		if strings.Contains(err.Error(), "Duplicate entry") {
			apiErr(w, http.StatusConflict, "node name already exists")
			return
		}
		apiErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// Distinguish rejected state changes from a missing node or a MySQL no-op.
		var approved, draining bool
		err := h.DB().QueryRowContext(ctx,
			"SELECT approved_at IS NOT NULL, is_draining FROM caddy_nodes WHERE id=?", id).Scan(&approved, &draining)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			apiErr(w, http.StatusNotFound, "not found")
			return
		case err != nil:
			apiErr(w, http.StatusInternalServerError, "update failed")
			return
		case in.IsEnabled != nil && !enabling && draining:
			apiErr(w, http.StatusConflict, errMigrationPending.Error())
			return
		case enabling && !approved:
			apiErr(w, http.StatusConflict, "node is not approved - approve it before enabling")
			return
		}
	}
	uid := apiCallerID(r)
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "node.updated", Entity: "node",
		EntityID: strconv.FormatInt(id, 10),
	})
	apiJSON(w, http.StatusOK, map[string]any{"id": id, "updated": true})
}

// errNodeHasRoutes: the node is still some route's primary or carries a
// stream; the FKs refuse the delete anyway, so do not touch the node's config.
var errNodeHasRoutes = errors.New("node has routes or streams; move or delete them first")

// clearReplicaNode empties the Caddy config of a node about to be deleted
// while it still carries secondary (fan-out) route copies. Deleting the row
// cascades those assignments away, after which nothing would ever remove the
// copies, so they would keep serving. A missing node is left to the delete.
func clearReplicaNode(ctx context.Context, db *sql.DB, svc *routes.Service, nodeID int64) error {
	if err := checkNodeBindings(ctx, db, nodeID); err != nil {
		return err
	}
	var apiURL string
	var primaries, replicas int
	err := db.QueryRowContext(ctx,
		`SELECT n.api_url,
		        (SELECT COUNT(*) FROM routes WHERE caddy_node_id = n.id)
		          + (SELECT COUNT(*) FROM stream_routes WHERE caddy_node_id = n.id),
		        (SELECT COUNT(*) FROM route_node_assignments WHERE node_id = n.id)
		   FROM caddy_nodes n WHERE n.id = ?`, nodeID,
	).Scan(&apiURL, &primaries, &replicas)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return err
	case primaries > 0:
		return errNodeHasRoutes
	case replicas == 0:
		return nil
	case svc == nil:
		return errors.New("routes service not wired")
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return svc.ClearNode(cctx, nodeID, apiURL)
}

func (h *APIHandlers) NodeDelete(w http.ResponseWriter, r *http.Request) {
	if !h.requireGlobalAPIAdmin(w, r) {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	db := h.DB()
	unlock, err := lockNodeDeletion(ctx, db, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			apiErr(w, http.StatusNotFound, "not found")
		} else if errors.Is(err, routes.ErrMigrationBusy) || errors.Is(err, errMigrationPending) {
			apiErr(w, http.StatusConflict, err.Error())
		} else {
			apiErr(w, http.StatusInternalServerError, "migration check failed")
		}
		return
	}
	defer unlock()

	// Refuse deletion when the node still serves active routes.
	var activeRoutes int
	if err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM routes WHERE caddy_node_id=? AND status NOT IN ('disabled','failed')", id,
	).Scan(&activeRoutes); err != nil {
		apiErr(w, http.StatusInternalServerError, "check failed")
		return
	}
	if activeRoutes > 0 {
		apiErr(w, http.StatusConflict, "node has "+strconv.Itoa(activeRoutes)+" active routes, reassign first")
		return
	}
	if err := clearReplicaNode(ctx, db, h.Routes, id); err != nil {
		if errors.Is(err, errNodeHasRoutes) {
			apiErr(w, http.StatusConflict, "node is referenced by routes")
			return
		}
		apiErr(w, http.StatusConflict, "node still serves replicated routes and could not be cleared ("+sanitizeErr(err)+"); retry, or decommission it from the panel")
		return
	}
	res, err := deleteNode(ctx, db, id)
	if err != nil {
		if errors.Is(err, errNodeHasRoutes) || strings.Contains(err.Error(), "foreign key") {
			apiErr(w, http.StatusConflict, "node is referenced by routes")
			return
		}
		apiErr(w, http.StatusInternalServerError, "delete failed")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	routes.DropPushMarker(ctx, db, id)
	uid := apiCallerID(r)
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "node.deleted", Entity: "node",
		EntityID: strconv.FormatInt(id, 10),
	})
	apiJSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
}
