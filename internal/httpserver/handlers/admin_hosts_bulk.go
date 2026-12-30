package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/quota"
	"github.com/host-yt/caddy-proxy-manager/internal/reseller"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

// HostsBulk applies one action (enable / disable / delete) to many
// routes at once. Failures are aggregated into the flash so the
// operator sees a partial-success summary instead of bailing on the
// first error.
func (h *AdminHandlers) HostsBulk(w http.ResponseWriter, r *http.Request) {
	if h.Routes == nil || h.DB() == nil {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	sess := middleware.SessionFromContext(r.Context())
	_ = r.ParseForm()
	action := r.FormValue("action")
	ids := r.Form["ids"]
	destNodeID, _ := strconv.ParseInt(strings.TrimSpace(r.FormValue("node_id")), 10, 64)
	if action == "" || len(ids) == 0 {
		redirectWithFlash(w, r, "/admin/hosts", "", "select rows and an action")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	ok, fail := 0, 0
	touchedNodes := map[int64]struct{}{}
	// Routes whose served config changed: their fan-out peers need a push too,
	// not just the anchor (a disabled route would keep serving on the peers).
	var pushRoutes []int64
	for _, s := range ids {
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil || id == 0 {
			fail++
			continue
		}
		// IDOR guard: a scoped admin may only bulk-act on its own tenants' routes.
		if !h.scopeCheckRoute(ctx, sess, id) {
			fail++
			continue
		}
		var nodeID int64
		_ = h.DB().QueryRowContext(ctx,
			"SELECT caddy_node_id FROM routes WHERE id = ?", id).Scan(&nodeID)
		switch action {
		case "delete":
			if derr := h.Routes.Delete(ctx, 0, id); derr != nil {
				fail++
				continue
			}
		case "disable":
			if _, derr := h.DB().ExecContext(ctx,
				"UPDATE routes SET status='disabled', updated_at=NOW() WHERE id=?", id); derr != nil {
				fail++
				continue
			}
			touchedNodes[nodeID] = struct{}{}
		case "enable":
			if werr := h.revalidateStoredWAF(ctx, sess, id); werr != nil {
				h.Logger.Warn("admin host bulk: enable rejected", "route_id", id, "err", werr)
				fail++
				continue
			}
			if _, derr := h.DB().ExecContext(ctx,
				"UPDATE routes SET status='pending_dns', last_error=NULL, updated_at=NOW() WHERE id=?", id); derr != nil {
				fail++
				continue
			}
			touchedNodes[nodeID] = struct{}{}
		case "set_tag":
			tag := strings.TrimSpace(r.FormValue("tag"))
			if len(tag) > 64 {
				tag = tag[:64]
			}
			if tag == "" {
				fail++
				continue
			}
			if _, derr := h.DB().ExecContext(ctx,
				"UPDATE routes SET tag=?, updated_at=NOW() WHERE id=?", tag, id); derr != nil {
				fail++
				continue
			}
		case "clear_tag":
			if _, derr := h.DB().ExecContext(ctx,
				"UPDATE routes SET tag=NULL, updated_at=NOW() WHERE id=?", id); derr != nil {
				fail++
				continue
			}
		case "move_node":
			if destNodeID <= 0 {
				fail++
				continue
			}
			oldNodeID, merr := h.moveRouteToNode(ctx, sess, id, destNodeID)
			if merr != nil {
				h.Logger.Warn("admin host bulk: move rejected", "route_id", id, "node_id", destNodeID, "err", merr)
				fail++
				continue
			}
			touchedNodes[oldNodeID] = struct{}{}
			touchedNodes[destNodeID] = struct{}{}
		case "maintenance_on":
			if _, derr := h.DB().ExecContext(ctx,
				"UPDATE routes SET maintenance_mode=1, updated_at=NOW() WHERE id=?", id); derr != nil {
				fail++
				continue
			}
			touchedNodes[nodeID] = struct{}{}
		case "maintenance_off":
			if _, derr := h.DB().ExecContext(ctx,
				"UPDATE routes SET maintenance_mode=0, updated_at=NOW() WHERE id=?", id); derr != nil {
				fail++
				continue
			}
			touchedNodes[nodeID] = struct{}{}
		case "retry_ssl":
			// Only resets routes with ssl_enabled to trigger cert re-issue.
			// domain_verified=1 is required: pending_ssl is a serving status, so
			// without it a scoped admin could repoint a route at an unowned
			// hostname and bulk-retry it straight back into the host matcher.
			// A disabled route is skipped: retrying must not re-enable it.
			var retryable int
			_ = h.DB().QueryRowContext(ctx,
				"SELECT COUNT(*) FROM routes WHERE id=? AND ssl_enabled=1 AND domain_verified=1 AND status <> 'disabled'", id).Scan(&retryable)
			if retryable == 0 {
				fail++
				continue
			}
			if _, derr := h.DB().ExecContext(ctx,
				"UPDATE routes SET status=?, last_error=NULL, updated_at=NOW() WHERE id=? AND ssl_enabled=1 AND domain_verified=1 AND status <> 'disabled'",
				"pending_ssl", id); derr != nil {
				fail++
				continue
			}
			touchedNodes[nodeID] = struct{}{}
		case "resync":
			// Queue node for immediate resync without changing route status.
			touchedNodes[nodeID] = struct{}{}
		default:
			fail++
			continue
		}
		switch action {
		case "disable", "enable", "maintenance_on", "maintenance_off", "retry_ssl", "resync":
			pushRoutes = append(pushRoutes, id)
		}
		ok++
	}
	// Durable push for every node serving a changed route (anchor + peers);
	// queued on its own context before the network-bound resyncs below.
	if len(pushRoutes) > 0 {
		go func() {
			defer recoverBg(h.Logger, "bulk-push")
			qctx, qcancel := context.WithTimeout(h.Routes.BackgroundCtx(), 30*time.Second)
			defer qcancel()
			for _, rid := range pushRoutes {
				h.Routes.SchedulePushForRoute(qctx, rid)
			}
		}()
	}
	// Single resync per affected node, not per row.
	for nodeID := range touchedNodes {
		nid := nodeID
		go func() {
			defer recoverBg(h.Logger, "resync")
			ctx, cancel := context.WithTimeout(h.Routes.BackgroundCtx(), 30*time.Second)
			defer cancel()
			_ = h.Routes.Resync(ctx, nid)
		}()
	}
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: actorUserID(sess), Action: "admin.host.bulk", Entity: "route",
		Meta: map[string]any{"action": action, "ok": ok, "fail": fail, "count": len(ids)},
	})
	msg := strconv.Itoa(ok) + " host(s) " + action + "d"
	if fail > 0 {
		msg += "; " + strconv.Itoa(fail) + " failed"
	}
	redirectWithFlash(w, r, "/admin/hosts", msg, "")
}

const placementNodeGroupSQL = `SELECT node_group_id FROM caddy_nodes
	WHERE id = ? AND approved_at IS NOT NULL AND is_enabled = 1 AND is_draining = 0`

// Hold the destination row until the new membership or listener commits.
func lockPlacementGroup(ctx context.Context, tx *sql.Tx, nodeID int64) (sql.NullInt64, error) {
	var group sql.NullInt64
	query := placementNodeGroupSQL
	if store.ForUpdate() != "" {
		query = placementNodeGroupSQL + " FOR UPDATE"
	}
	err := tx.QueryRowContext(ctx, query, nodeID).Scan(&group)
	return group, err
}

// moveRouteToNode repoints a route at destNodeID and returns the previous node.
// Destination is resolved and authorized INSIDE the tx: it must exist, be
// approved and enabled, and - for anyone who is not a full platform admin -
// live in the same node group the route's service is placed in. Owning the
// route is not owning the fleet; a cross-group move lands a tenant's config on
// another tenant's (or a platform) node.
func (h *AdminHandlers) moveRouteToNode(ctx context.Context, sess *auth.Session, routeID, destNodeID int64) (oldNodeID int64, err error) {
	tenantScoped, provOK := h.selfProvisionScope(ctx, sess)
	platform := provOK && !tenantScoped

	answers, err := routes.ResolveRoutePlacement(ctx, h.DB(), routeID, false)
	if err != nil {
		return 0, err
	}
	tx, err := h.DB().BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }() // no-op once committed

	var srcGroupID sql.NullInt64
	if err = tx.QueryRowContext(ctx,
		`SELECT r.caddy_node_id, s.node_group_id
		   FROM routes r JOIN services s ON s.id = r.service_id
		  WHERE r.id = ?`, routeID).Scan(&oldNodeID, &srcGroupID); err != nil {
		return 0, err
	}
	destGroupID, err := lockPlacementGroup(ctx, tx, destNodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, errors.New("destination node not found, not approved, disabled or draining")
		}
		return 0, err
	}
	if !platform && (!srcGroupID.Valid || !destGroupID.Valid || srcGroupID.Int64 != destGroupID.Int64) {
		return 0, errors.New("destination node is outside the route's placement group")
	}
	if err := routes.CheckRoutePlacement(ctx, tx, routeID, destNodeID, true, answers); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx,
		"UPDATE routes SET caddy_node_id=?, updated_at=NOW() WHERE id=?", destNodeID, routeID); err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return oldNodeID, nil
}

// errSelfClientOutOfScope: the caller's self-client is owned by a different
// tenant than the caller (a super admin moved or released it). Safe to show.
var errSelfClientOutOfScope = errors.New("your admin client belongs to a different reseller - ask a super admin to reassign it")

// lookupAdminClient returns zero if the admin has no self-client yet.
// Preflight can screen tunnel ownership without reserving a client slot.
func lookupAdminClient(ctx context.Context, db rowQuerier, userID, resellerID int64) (int64, error) {
	const lookup = "SELECT id, reseller_id FROM clients WHERE user_id = ?"
	query := lookup
	if _, ok := db.(*sql.Tx); ok && store.ForUpdate() != "" {
		// Avoid starting a quota snapshot before the reseller lock.
		query = lookup + " FOR UPDATE"
	}
	var id int64
	var owner sql.NullInt64
	err := db.QueryRowContext(ctx, query, userID).Scan(&id, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if owner.Int64 != resellerID || owner.Valid != (resellerID > 0) {
		return 0, errSelfClientOutOfScope
	}
	return id, nil
}

// ensureAdminClientTx returns the self-client for an admin, creating it on first
// use. Each user has at most one clients row (uq_clients_user). resellerID is
// the caller's Session.ResellerID: a new self-client carries it, so hosts and
// streams they self-provision stay inside their reseller scope (scope is
// derived from clients.reseller_id). An existing self-client whose owner
// differs is refused, never re-owned: ownership changes only through the
// super-admin assign/release action, and rewriting it here would undo one.
func ensureAdminClientTx(ctx context.Context, tx *sql.Tx, userID, resellerID int64) (int64, error) {
	id, err := lookupAdminClient(ctx, tx, userID, resellerID)
	if err != nil || id != 0 {
		return id, err
	}
	var resellerCol any
	if resellerID > 0 {
		if err := (&quota.Service{}).CanCreateClient(ctx, tx, resellerID); err != nil {
			return 0, err
		}
		resellerCol = resellerID
	}
	res, err := tx.ExecContext(ctx,
		"INSERT INTO clients (user_id, display_name, reseller_id) VALUES (?, ?, ?)",
		userID, "admin (self)", resellerCol)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ensureAdminPlan returns the id of the "_admin-self" plan, creating it
// in the supplied node_group on first call. The plan is kind=npm with
// no caps so admin hosts never trip plan limits.
func ensureAdminPlan(ctx context.Context, db *sql.DB, nodeGroupID int64) (int64, error) {
	// The name is unique across pools. Keep the original name where possible.
	pool := strconv.FormatInt(nodeGroupID, 10)
	for attempt := 0; ; attempt++ {
		name := internalAdminPlanName
		if attempt == 1 {
			name += "-" + pool
		} else if attempt > 1 {
			// Older plans may occupy both names. Stay within the reserved range.
			name += "-0-" + pool + "-" + strconv.Itoa(attempt-1)
		}
		var id int64
		var stored string
		var platform bool
		lookup := func() error {
			return db.QueryRowContext(ctx,
				"SELECT id, name, node_group_id=? AND reseller_id IS NULL AND kind='npm' FROM plans WHERE name=?",
				nodeGroupID, name).Scan(&id, &stored, &platform)
		}
		if err := lookup(); err == nil {
			if platform && stored == name {
				return id, nil
			}
			continue
		} else if !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		res, err := db.ExecContext(ctx,
			`INSERT INTO plans (name, kind, max_domains, max_ports, ssl_enabled,
			   path_routing_enabled, wildcard_enabled, websocket_enabled, external_proxy_enabled, node_group_id)
			 VALUES (?, 'npm', 1000000, 1000000, 1, 1, 1, 1, 1, ?)`, name, nodeGroupID)
		if err == nil {
			return res.LastInsertId()
		}
		// A concurrent first use may have won the insert.
		if lookup() == nil && platform && stored == name {
			return id, nil
		}
		if !strings.Contains(err.Error(), "Duplicate entry") && !strings.Contains(err.Error(), "UNIQUE constraint") {
			return 0, err
		}
	}
}

// Hosts and imports both provision inside the route creation transaction.
func (h *AdminHandlers) adminServiceProvisioner(ctx context.Context, sess *auth.Session, backendIP string, port int, planID, nodeGroupID int64) routes.ServiceProvisioner {
	return h.adminServiceProvisionerWithResolution(ctx, sess, backendIP, port, planID, nodeGroupID, 0, false)
}

func (h *AdminHandlers) adminServiceProvisionerWithResolution(ctx context.Context, sess *auth.Session, backendIP string, port int, planID, nodeGroupID, viaWGPeerID int64, resolveNodeSide bool) routes.ServiceProvisioner {
	return func(tx *sql.Tx) (int64, int64, error) {
		clientID, err := ensureAdminClientTx(ctx, tx, sess.UserID, sess.ResellerID)
		if err != nil {
			if errors.Is(err, errSelfClientOutOfScope) {
				return 0, 0, err
			}
			h.Logger.Error("admin hosts: ensure client", "err", err)
			return 0, 0, errors.New("could not provision admin client")
		}
		id, err := ensureAdminServiceWithResolution(ctx, tx, h.Quota, clientID, backendIP, port, planID, nodeGroupID, viaWGPeerID, resolveNodeSide)
		if err != nil {
			if errors.Is(err, routes.ErrForeignTunnel) || errors.Is(err, routes.ErrTunnelNotOnNode) {
				return 0, 0, err
			}
			h.Logger.Error("admin hosts: ensure service", "err", err)
			return 0, 0, errors.New("could not provision admin service")
		}
		return clientID, id, nil
	}
}

// ensureAdminService finds or creates a services row keyed on
// (client_id, backend_ip, node_group_id) whose port range contains port
// (port <= 0 matches any range). The group is part of the key because route
// placement follows the service's group: reusing a service from another group
// would place the route outside the group the caller was authorized for. A new service's port range is the full 1..65535 so a
// single service can carry many admin-added routes. New backends get
// new services on demand; deleting the last route does not GC the
// service (cheap, lets the admin reuse it later). A new service counts against
// the owning reseller's service cap, checked in the transaction that inserts it.
func ensureAdminService(ctx context.Context, tx *sql.Tx, q *quota.Service, clientID int64, backendIP string, port int, planID, nodeGroupID int64) (int64, error) {
	return ensureAdminServiceWithResolution(ctx, tx, q, clientID, backendIP, port, planID, nodeGroupID, 0, false)
}

func ensureAdminServiceWithResolution(ctx context.Context, tx *sql.Tx, q *quota.Service, clientID int64, backendIP string, port int, planID, nodeGroupID, viaWGPeerID int64, resolveNodeSide bool) (int64, error) {
	// Serialize first use before looking up the backend. A competing request
	// may have committed the service while we waited for the client lock.
	resellerID, err := reseller.LockClientPlan(ctx, tx, clientID, planID, 0)
	if err != nil {
		return 0, err
	}
	// Lock the owner even on reuse, before any consistent read establishes
	// the MySQL snapshot used for the initial route's aggregate quota.
	if resellerID != 0 {
		var locked int64
		if err := tx.QueryRowContext(ctx, //nolint:gosec // Fixed dialect lock clause.
			"SELECT id FROM resellers WHERE id=?"+store.ForUpdate(), resellerID).Scan(&locked); err != nil {
			return 0, err
		}
	}
	// Check both new and reused services. Redirects
	// use a fixed sentinel and their bookkeeping service is never dialed.
	if port != 0 || backendIP != "0.0.0.0" {
		err := routes.CheckNewHostBackendTx(ctx, tx, nodeGroupID, clientID, viaWGPeerID, backendIP, resolveNodeSide)
		if err != nil && (!resolveNodeSide || !errors.Is(err, streamguard.ErrUnresolved)) {
			return 0, err
		}
	}
	var id int64
	err = tx.QueryRowContext(ctx, //nolint:gosec // Fixed dialect lock clause.
		`SELECT id FROM services WHERE client_id = ? AND backend_ip = ? AND node_group_id = ?
		   AND (? <= 0 OR (allowed_port_start <= ? AND allowed_port_end >= ?))
		 ORDER BY id LIMIT 1`+store.ForUpdate(),
		clientID, backendIP, nodeGroupID, port, port, port).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if resellerID != 0 {
		if q == nil {
			q = &quota.Service{}
		}
		if err := q.CanCreateService(ctx, tx, resellerID, planID); err != nil {
			return 0, err
		}
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO services (client_id, name, backend_ip, allowed_port_start, allowed_port_end,
		   plan_id, node_group_id, status)
		 VALUES (?, ?, ?, 1, 65535, ?, ?, 'active')`,
		clientID, "admin "+backendIP, backendIP, planID, nodeGroupID)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}
