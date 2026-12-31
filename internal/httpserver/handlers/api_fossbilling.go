package handlers

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/quota"
	"github.com/host-yt/caddy-proxy-manager/internal/reseller"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// FOSSBillingHandlers handles provisioning calls from a FOSSBilling instance.
// All endpoints sit behind the shared APIKeyAuth + APIQuota middleware.
type FOSSBillingHandlers struct {
	DB     func() *sql.DB
	Routes *routes.Service
	// AdminScope resolves the key owner's tenancy. nil = no scoping (tests).
	AdminScope *adminscope.Service
}

// fbScoped reports whether the caller's tenancy must be checked at all. A nil
// caller counts as maximally limited so an unauthenticated path fails closed.
func (h *FOSSBillingHandlers) fbScoped(r *http.Request) bool {
	if h.AdminScope == nil {
		return false
	}
	c := middleware.CallerFromContext(r.Context())
	if c == nil {
		return true
	}
	return c.Role != "super_admin" && c.Role != "api"
}

// fbAllowClient verifies a limited caller owns clientID. Unrestricted platform
// keys short-circuit, so their behaviour is unchanged. Fails closed.
func (h *FOSSBillingHandlers) fbAllowClient(ctx context.Context, r *http.Request, clientID int64) bool {
	if !h.fbScoped(r) {
		return true
	}
	c := middleware.CallerFromContext(r.Context())
	if c == nil {
		return false
	}
	ok, err := h.AdminScope.CanAccessClient(ctx, c.UserID, clientID)
	return err == nil && ok
}

// fbUnrestricted reports whether the key owner is a full platform admin (used
// for tenant-creating calls that have no client to scope against). Fails closed.
func (h *FOSSBillingHandlers) fbUnrestricted(ctx context.Context, r *http.Request) bool {
	if !h.fbScoped(r) {
		return true
	}
	c := middleware.CallerFromContext(r.Context())
	if c == nil {
		return false
	}
	_, all, err := h.AdminScope.ScopeFilter(ctx, c.UserID)
	return err == nil && all
}

// fbAllowService resolves a service to its owning client and checks access.
func (h *FOSSBillingHandlers) fbAllowService(ctx context.Context, r *http.Request, svcID int64) bool {
	if !h.fbScoped(r) {
		return true
	}
	db := h.DB()
	if db == nil {
		return false
	}
	var cid int64
	if err := db.QueryRowContext(ctx, "SELECT client_id FROM services WHERE id = ?", svcID).Scan(&cid); err != nil {
		return false
	}
	return h.fbAllowClient(ctx, r, cid)
}

// ---- helpers ---------------------------------------------------------------

// fbJSON writes a JSON response; shared with apiJSON but avoids cross-file dep.
func fbJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fbErr(w http.ResponseWriter, status int, msg string) {
	fbJSON(w, status, map[string]string{"error": msg})
}

// randPassword generates a cryptographically random 24-char hex password
// used when FOSSBilling creates a client without specifying one.
func randPassword() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ---- Client ----------------------------------------------------------------

// ProvisionClient creates a user + client row for the FOSSBilling customer.
// FOSSBilling sends: email, name, [plan_id], [external_ref].
// A random password is set; the customer uses the panel's forgot-password flow.
func (h *FOSSBillingHandlers) ProvisionClient(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		fbErr(w, http.StatusForbidden, "admin role required")
		return
	}
	var in struct {
		Email       string `json:"email"`
		Name        string `json:"name"`
		PlanID      int64  `json:"plan_id"`
		ExternalRef string `json:"external_ref"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fbErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	in.Name = strings.TrimSpace(in.Name)
	if in.Email == "" || in.Name == "" {
		fbErr(w, http.StatusBadRequest, "email and name required")
		return
	}
	db := h.DB()
	if db == nil {
		fbErr(w, http.StatusServiceUnavailable, "db not ready")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()

	// Creating a tenant is global: a limited key has no client to own it.
	if !h.fbUnrestricted(ctx, r) {
		fbErr(w, http.StatusForbidden, "global admin scope required")
		return
	}

	hash, err := auth.HashPassword(randPassword())
	if err != nil {
		fbErr(w, http.StatusInternalServerError, "hash failed")
		return
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		fbErr(w, http.StatusInternalServerError, "tx failed")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	res, err := tx.ExecContext(ctx,
		"INSERT INTO users (email, password_hash, password_set, role, full_name, is_active) VALUES (?, ?, 1, 'client', ?, 1)",
		in.Email, hash, in.Name)
	if err != nil {
		if store.IsDuplicate(err) {
			// SQLite has one connection: release it before the lookup.
			_ = tx.Rollback()
			uid, cid, lerr := fbExistingClient(ctx, db, in.Email, in.ExternalRef)
			if lerr == nil {
				fbJSON(w, http.StatusOK, map[string]any{"user_id": uid, "client_id": cid})
				return
			}
			if !errors.Is(lerr, sql.ErrNoRows) {
				fbErr(w, http.StatusInternalServerError, "client lookup failed")
				return
			}
			fbErr(w, http.StatusConflict, "email already exists")
			return
		}
		fbErr(w, http.StatusInternalServerError, "user insert failed")
		return
	}
	userID, _ := res.LastInsertId()

	var extRef sql.NullString
	if in.ExternalRef != "" {
		extRef = sql.NullString{String: in.ExternalRef, Valid: true}
	}
	cres, err := tx.ExecContext(ctx,
		"INSERT INTO clients (user_id, display_name, external_ref) VALUES (?, ?, ?)",
		userID, in.Name, extRef)
	if err != nil {
		fbErr(w, http.StatusInternalServerError, "client insert failed")
		return
	}
	clientID, _ := cres.LastInsertId()

	if err := tx.Commit(); err != nil {
		fbErr(w, http.StatusInternalServerError, "commit failed")
		return
	}

	uid := apiCallerID(r)
	audit.Write(ctx, db, nil, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "fossbilling.client.create",
		Entity: "client", EntityID: strconv.FormatInt(clientID, 10),
		Meta: map[string]any{"email": in.Email, "ext": in.ExternalRef},
	})
	fbJSON(w, http.StatusCreated, map[string]any{"user_id": userID, "client_id": clientID})
}

// fbExistingClient finds the client an earlier attempt of the same order
// created, so a billing retry after a lost response gets its ids back. Email
// alone is not enough: without a matching external_ref it stays a conflict.
func fbExistingClient(ctx context.Context, db *sql.DB, email, ref string) (userID, clientID int64, err error) {
	if ref == "" {
		return 0, 0, sql.ErrNoRows
	}
	err = db.QueryRowContext(ctx,
		`SELECT u.id, c.id FROM clients c JOIN users u ON u.id = c.user_id
		 WHERE u.email = ? AND u.role = 'client' AND c.reseller_id IS NULL AND HEX(c.external_ref) = HEX(?)
		 ORDER BY c.id LIMIT 1`, email, ref).Scan(&userID, &clientID)
	return userID, clientID, err
}

// ---- Service ---------------------------------------------------------------

// Compare opaque references byte-for-byte even under MySQL's default collation.
// Prefer active subscriptions, then resumable ones, breaking ties by oldest ID.
func fbExistingService(ctx context.Context, tx *sql.Tx, clientID int64, ref string) (int64, error) {
	var id int64
	var status string
	err := tx.QueryRowContext(ctx,
		`SELECT id, status FROM services WHERE client_id = ? AND HEX(external_reference) = HEX(?)
		 ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'suspended' THEN 1 ELSE 2 END, id
		 LIMIT 1`, clientID, ref).Scan(&id, &status)
	if err == nil && status == "terminated" {
		return 0, routes.ErrServiceTerminated
	}
	return id, err
}

// ProvisionService creates a service record and assigns a plan to a client.
// FOSSBilling sends: client_id, name, backend_ip, plan_id, port_start, port_end, external_ref.
func (h *FOSSBillingHandlers) ProvisionService(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		fbErr(w, http.StatusForbidden, "admin role required")
		return
	}
	var in struct {
		ClientID    int64  `json:"client_id"`
		Name        string `json:"name"`
		BackendIP   string `json:"backend_ip"`
		PlanID      int64  `json:"plan_id"`
		PortStart   int    `json:"port_start"`
		PortEnd     int    `json:"port_end"`
		ExternalRef string `json:"external_ref"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fbErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if in.ClientID == 0 || in.Name == "" || in.BackendIP == "" || in.PlanID == 0 {
		fbErr(w, http.StatusBadRequest, "client_id, name, backend_ip, plan_id required")
		return
	}
	if net.ParseIP(in.BackendIP) == nil {
		fbErr(w, http.StatusBadRequest, "backend_ip invalid")
		return
	}
	if in.PortStart < 1 || in.PortEnd > 65535 || in.PortStart > in.PortEnd {
		fbErr(w, http.StatusBadRequest, "port range invalid")
		return
	}
	// Match VARCHAR(128) so permissive MySQL cannot truncate the retry key.
	if strings.TrimSpace(in.ExternalRef) == "" || utf8.RuneCountInString(in.ExternalRef) > 128 {
		fbErr(w, http.StatusBadRequest, "external_ref must be nonblank and at most 128 characters")
		return
	}

	db := h.DB()
	if db == nil {
		fbErr(w, http.StatusServiceUnavailable, "db not ready")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()

	if !h.fbAllowClient(ctx, r, in.ClientID) {
		fbErr(w, http.StatusForbidden, "client not in scope")
		return
	}
	// Same fail-closed screen as the web path: loopback/link-local/metadata
	// plus managed node and control-plane addresses. After the scope check so
	// an out-of-scope caller learns nothing about the deny set.
	if err := screenBackendHost(ctx, db, in.BackendIP, 0); err != nil {
		fbErr(w, http.StatusBadRequest, "backend_ip not allowed: "+sanitizeErr(err))
		return
	}

	scope, err := featureScopeForKey(ctx, h.DB(), middleware.CallerFromContext(r.Context()), h.fbUnrestricted(ctx, r))
	if err != nil {
		fbErr(w, http.StatusForbidden, "scope unresolved")
		return
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		fbErr(w, http.StatusInternalServerError, "service insert failed")
		return
	}
	defer rollbackTx(tx)
	rid, err := reseller.LockClientPlan(ctx, tx, in.ClientID, in.PlanID, scope.ResellerID)
	if err != nil {
		fbErr(w, http.StatusForbidden, "plan outside your scope")
		return
	}
	// A retry lookup establishes MySQL's repeatable-read snapshot. Lock the
	// reseller first so quota counts see other clients' committed creates.
	if rid != 0 {
		var locked int64
		if err := tx.QueryRowContext(ctx, //nolint:gosec // Fixed dialect lock clause.
			"SELECT id FROM resellers WHERE id=?"+store.ForUpdate(), rid).Scan(&locked); err != nil {
			fbErr(w, http.StatusInternalServerError, "reseller lookup failed")
			return
		}
	}
	// The client lock serializes retries.
	if existingID, err := fbExistingService(ctx, tx, in.ClientID, in.ExternalRef); !errors.Is(err, sql.ErrNoRows) {
		switch {
		case err == nil:
			fbJSON(w, http.StatusOK, map[string]any{"service_id": existingID})
		case errors.Is(err, routes.ErrServiceTerminated):
			fbErr(w, http.StatusConflict, "service for this external_ref is terminated")
		default:
			fbErr(w, http.StatusInternalServerError, "service lookup failed")
		}
		return
	}
	if rid != 0 {
		q := quota.Service{DB: h.DB}
		if err := q.CanCreateService(ctx, tx, rid, in.PlanID); err != nil {
			fbErr(w, http.StatusForbidden, "service quota reached or check failed")
			return
		}
	}
	var nodeGroupID int64
	if err := tx.QueryRowContext(ctx,
		"SELECT node_group_id FROM plans WHERE id = ?", in.PlanID,
	).Scan(&nodeGroupID); err != nil {
		fbErr(w, http.StatusBadRequest, "plan not found")
		return
	}
	if scope.Limited && reseller.RequireNodeGroup(ctx, tx, rid, nodeGroupID) != nil {
		fbErr(w, http.StatusForbidden, errPlacementNotGranted.Error())
		return
	}
	if err := routes.CheckServiceBackend(ctx, tx, 0, nodeGroupID, in.ClientID, in.BackendIP); err != nil {
		fbErr(w, http.StatusBadRequest, "backend_ip not allowed: "+sanitizeErr(err))
		return
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO services (client_id, name, backend_ip, allowed_port_start, allowed_port_end,
		   plan_id, node_group_id, status, external_reference)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)`,
		in.ClientID, in.Name, in.BackendIP, in.PortStart, in.PortEnd,
		in.PlanID, nodeGroupID, in.ExternalRef)
	if err != nil {
		fbErr(w, http.StatusInternalServerError, "service insert failed")
		return
	}
	svcID, err := res.LastInsertId()
	if err != nil || tx.Commit() != nil {
		fbErr(w, http.StatusInternalServerError, "service insert failed")
		return
	}

	uid := apiCallerID(r)
	audit.Write(ctx, db, nil, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "fossbilling.service.create",
		Entity: "service", EntityID: strconv.FormatInt(svcID, 10),
		Meta: map[string]any{"name": in.Name, "client_id": in.ClientID, "ext": in.ExternalRef},
	})
	fbJSON(w, http.StatusCreated, map[string]any{"service_id": svcID})
}

// ---- Route -----------------------------------------------------------------

// ProvisionRoute creates a proxy route for a service.
// FOSSBilling sends: service_id, domain, upstream_port, [path_prefix, ssl, websocket, force_https].
func (h *FOSSBillingHandlers) ProvisionRoute(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		fbErr(w, http.StatusForbidden, "admin role required")
		return
	}
	var in struct {
		ServiceID    int64  `json:"service_id"`
		Domain       string `json:"domain"`
		UpstreamPort int    `json:"upstream_port"`
		PathPrefix   string `json:"path_prefix"`
		SSL          bool   `json:"ssl"`
		WebSocket    bool   `json:"websocket"`
		ForceHTTPS   bool   `json:"force_https"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fbErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if in.ServiceID == 0 || in.Domain == "" || in.UpstreamPort == 0 {
		fbErr(w, http.StatusBadRequest, "service_id, domain, upstream_port required")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	unrestricted := h.fbUnrestricted(ctx, r)
	var ownerScope int64
	if !unrestricted {
		db := h.DB()
		if db == nil || db.QueryRowContext(ctx, "SELECT client_id FROM services WHERE id = ?", in.ServiceID).Scan(&ownerScope) != nil ||
			ownerScope == 0 || !h.fbAllowClient(ctx, r, ownerScope) {
			fbErr(w, http.StatusForbidden, "service not in scope")
			return
		}
	}

	scope, err := featureScopeForKey(ctx, h.DB(), middleware.CallerFromContext(r.Context()), unrestricted)
	if err != nil {
		fbErr(w, http.StatusForbidden, "scope unresolved")
		return
	}
	id, err := h.Routes.Create(ctx, ownerScope, routes.CreateInput{
		Scope:        scope,
		ServiceID:    in.ServiceID,
		UpstreamPort: in.UpstreamPort,
		Domain:       in.Domain,
		PathPrefix:   in.PathPrefix,
		SSL:          in.SSL,
		WebSocket:    in.WebSocket,
		ForceHTTPS:   in.ForceHTTPS,
	})
	if err != nil {
		switch {
		case errors.Is(err, routes.ErrForeignTunnel), errors.Is(err, routes.ErrInvalidRouteField):
			fbErr(w, http.StatusBadRequest, "upstream target is not allowed")
		case errors.Is(err, routes.ErrServiceChanged):
			fbErr(w, http.StatusConflict, routes.ErrServiceChanged.Error())
		case errors.As(err, &reseller.ErrPlanBounds{}):
			fbErr(w, http.StatusForbidden, err.Error())
		case errors.Is(err, routes.ErrPortOutOfRange):
			fbErr(w, http.StatusBadRequest, "port out of range")
		case errors.Is(err, routes.ErrPortInUse):
			fbErr(w, http.StatusConflict, "port already in use by another route")
		case errors.Is(err, routes.ErrInvalidDomain):
			fbErr(w, http.StatusBadRequest, "invalid domain")
		case errors.Is(err, routes.ErrUnsafePlaceholder):
			fbErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, routes.ErrDomainTaken):
			fbErr(w, http.StatusConflict, "domain already mapped")
		case errors.Is(err, routes.ErrNoNodeFound):
			fbErr(w, http.StatusConflict, "no node available")
		case errors.Is(err, routes.ErrNodeAtCapacity):
			fbErr(w, http.StatusConflict, "node reached max_routes while creating; retry")
		case errors.Is(err, quota.ErrDomainQuota):
			fbErr(w, http.StatusForbidden, err.Error())
		case errors.Is(err, routes.ErrMaxDomains):
			fbErr(w, http.StatusConflict, "plan domain limit reached")
		case errors.Is(err, routes.ErrMaxPorts):
			fbErr(w, http.StatusConflict, "plan port limit reached")
		default:
			fbErr(w, http.StatusInternalServerError, "route create failed")
		}
		return
	}

	uid := apiCallerID(r)
	audit.Write(ctx, h.DB(), nil, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "fossbilling.route.create",
		Entity: "route", EntityID: strconv.FormatInt(id, 10),
		Meta: map[string]any{"domain": in.Domain, "service_id": in.ServiceID},
	})
	fbJSON(w, http.StatusCreated, map[string]any{"route_id": id})
}

func fbReference(r *http.Request) routes.BillingReference {
	q := r.URL.Query()
	id, err := strconv.ParseInt(q.Get("client_id"), 10, 64)
	if err != nil {
		return routes.BillingReference{}
	}
	return routes.BillingReference{ClientID: id, Ref: q.Get("external_ref")}
}

// ---- Suspend ---------------------------------------------------------------

// SuspendService sets service status to 'suspended' and stops its routes from
// being served. Route definitions are kept so an unsuspend can restore them.
func (h *FOSSBillingHandlers) SuspendService(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		fbErr(w, http.StatusForbidden, "admin role required")
		return
	}
	svcID, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if svcID == 0 {
		fbErr(w, http.StatusBadRequest, "invalid id")
		return
	}

	db := h.DB()
	if db == nil {
		fbErr(w, http.StatusServiceUnavailable, "db not ready")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if !h.fbAllowService(ctx, r, svcID) {
		fbErr(w, http.StatusForbidden, "service not in scope")
		return
	}

	// Suspend through the domain lifecycle. This used to call Routes.Delete in
	// a loop, which physically deleted the route rows: a later unsuspend had
	// nothing left to restore. Routes now stop serving and survive.
	if h.Routes == nil {
		fbErr(w, http.StatusServiceUnavailable, "route service not ready")
		return
	}
	switch err := h.Routes.SuspendBillingService(ctx, svcID, fbReference(r)); {
	case errors.Is(err, routes.ErrServiceNotFound):
		fbErr(w, http.StatusNotFound, "service not found")
		return
	case errors.Is(err, routes.ErrServiceTerminated):
		fbErr(w, http.StatusConflict, "service is terminated")
		return
	case err != nil:
		fbErr(w, http.StatusInternalServerError, "suspend failed")
		return
	}

	uid := apiCallerID(r)
	audit.Write(ctx, db, nil, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "fossbilling.service.suspend",
		Entity: "service", EntityID: strconv.FormatInt(svcID, 10),
	})
	fbJSON(w, http.StatusOK, map[string]any{"service_id": svcID, "suspended": true})
}

// ---- Delete ----------------------------------------------------------------

// DeleteService deletes the service with its routes and streams.
func (h *FOSSBillingHandlers) DeleteService(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		fbErr(w, http.StatusForbidden, "admin role required")
		return
	}
	svcID, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if svcID == 0 {
		fbErr(w, http.StatusBadRequest, "invalid id")
		return
	}

	db := h.DB()
	if db == nil {
		fbErr(w, http.StatusServiceUnavailable, "db not ready")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	if !h.fbAllowService(ctx, r, svcID) {
		fbErr(w, http.StatusForbidden, "service not in scope")
		return
	}

	if h.Routes == nil {
		fbErr(w, http.StatusServiceUnavailable, "route service not ready")
		return
	}
	// Routes, streams and node pushes all go through the domain delete.
	if err := h.Routes.DeleteBillingService(ctx, svcID, fbReference(r)); err != nil {
		if errors.Is(err, routes.ErrServiceNotFound) {
			fbErr(w, http.StatusNotFound, "service not found")
			return
		}
		fbErr(w, http.StatusInternalServerError, "service delete failed")
		return
	}

	uid := apiCallerID(r)
	audit.Write(ctx, db, nil, r, audit.Entry{
		UserID: &uid, ActorType: audit.ActorAPI, Action: "fossbilling.service.delete",
		Entity: "service", EntityID: strconv.FormatInt(svcID, 10),
	})
	fbJSON(w, http.StatusOK, map[string]any{"service_id": svcID, "deleted": true})
}
