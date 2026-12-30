// Service lifecycle: the single implementation of suspend / resume / terminate.
// Every transport (panel form, bulk action, REST API, FOSSBilling) calls these;
// none of them writes services.status or routes.status on its own, so the three
// entry points cannot drift into three different operations again (HPG-007).
package routes

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// Why a route sits in status 'disabled'. NULL/"" means an operator turned it
// off by hand and only an operator may turn it back on.
const (
	DisabledByServiceSuspend    = "service_suspended"
	DisabledByServiceTerminated = "service_terminated"
)

var (
	// ErrServiceNotFound: no services row with that id.
	ErrServiceNotFound = errors.New("service not found")
	// ErrServiceTerminated: a terminated service is final - it neither
	// suspends nor resumes.
	ErrServiceTerminated = errors.New("service is terminated")
	// ErrServiceNotSuspended: resume was asked for a service that is not
	// suspended.
	ErrServiceNotSuspended = errors.New("service is not suspended")
)

// servingStatuses are the route statuses that reach (or are about to reach) a
// node's config. Suspending flips exactly these to 'disabled'.
var servingStatuses = []any{"active", "dns_ok", "pending_ssl"}

// SuspendService stops serving every route of the service and records that the
// service, not an operator, disabled them. Route rows are never deleted.
func (s *Service) SuspendService(ctx context.Context, serviceID int64) error {
	return s.setServiceState(ctx, serviceID, "suspended")
}

// ResumeService puts a suspended service back to active and re-enables only the
// routes SuspendService disabled - a route an operator disabled by hand stays
// disabled.
func (s *Service) ResumeService(ctx context.Context, serviceID int64) error {
	return s.setServiceState(ctx, serviceID, "active")
}

// TerminateService is the terminal form of suspend: routes stop serving and
// resume can never bring them back, but their definitions survive so an
// operator can still inspect or export them.
func (s *Service) TerminateService(ctx context.Context, serviceID int64) error {
	return s.setServiceState(ctx, serviceID, "terminated")
}

// setServiceState is the whole contract: one transaction for the service row
// and its routes, one computation of every affected node, one push per node
// after commit.
func (s *Service) setServiceState(ctx context.Context, serviceID int64, target string) error {
	if s == nil || s.DB == nil {
		return errors.New("route service not ready")
	}
	// Nodes are collected before the transaction and cover every route of the
	// service (any status, primary node plus fan-out peers): after a suspend the
	// node must be rebuilt even for a route that was not serving.
	nodes, err := s.serviceNodes(ctx, serviceID)
	if err != nil {
		return err
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var cur string
	// Locked: a concurrent terminate must not be overwritten by a resume or
	// suspend that read the old status.
	switch err := tx.QueryRowContext(ctx, "SELECT status FROM services WHERE id = ?"+store.ForUpdate(), serviceID).Scan(&cur); {
	case errors.Is(err, sql.ErrNoRows):
		return ErrServiceNotFound
	case err != nil:
		return fmt.Errorf("service lookup: %w", err)
	}
	if cur == "terminated" {
		return ErrServiceTerminated
	}
	if target == "active" && cur != "suspended" {
		return ErrServiceNotSuspended
	}

	if _, err := tx.ExecContext(ctx, "UPDATE services SET status = ? WHERE id = ?", target, serviceID); err != nil {
		return fmt.Errorf("service status: %w", err)
	}

	if target == "active" {
		// Only what the suspend disabled. disabled_reason is the difference
		// between "billing turned this off" and "the operator turned it off".
		if _, err := tx.ExecContext(ctx,
			`UPDATE routes SET status = CASE WHEN domain_verified = 1 THEN 'active' ELSE 'pending_dns' END,
			                   disabled_reason = NULL, updated_at = NOW()
			  WHERE service_id = ? AND status = 'disabled' AND disabled_reason = ?`,
			serviceID, DisabledByServiceSuspend); err != nil {
			return fmt.Errorf("route enable: %w", err)
		}
	} else {
		reason := DisabledByServiceSuspend
		if target == "terminated" {
			reason = DisabledByServiceTerminated
		}
		args := append([]any{reason, serviceID}, servingStatuses...)
		if _, err := tx.ExecContext(ctx,
			`UPDATE routes SET status = 'disabled', disabled_reason = ?, updated_at = NOW()
			  WHERE service_id = ? AND status IN (?, ?, ?)`, args...); err != nil {
			return fmt.Errorf("route disable: %w", err)
		}
	}

	if err := s.markPushPending(ctx, tx, nodes...); err != nil {
		return fmt.Errorf("push marker: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, n := range nodes {
		s.SchedulePush(n)
	}
	return nil
}

// DeleteService removes a service and everything under it, so no node keeps
// serving it. Routes go through Delete (node counters, per-node removal); the
// service's streams cascade with its row, so their nodes get a push marker in
// the same transaction. Every service delete (panel, bulk, REST, FOSSBilling)
// calls this; a bare DELETE FROM services would leave listeners deployed.
// ponytail: a route created between the enumeration and the delete cascades
// without its node counter decrement; ReconcileDrift still removes it.
func (s *Service) DeleteService(ctx context.Context, serviceID int64) error {
	if s == nil || s.DB == nil {
		return errors.New("route service not ready")
	}
	routeIDs, err := s.serviceRouteIDs(ctx, serviceID)
	if err != nil {
		return err
	}
	routeNodes := make(map[int64][]int64, len(routeIDs))
	for _, rid := range routeIDs {
		n, err := s.routeNodes(ctx, 0, rid)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("route %d delete: %w", rid, err)
		}
		if err == nil {
			routeNodes[rid] = n
		}
	}
	nodes, err := s.serviceNodes(ctx, serviceID)
	if err != nil {
		return err
	}
	// One transaction: a failure leaves the service whole, never half-deleted.
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for rid, n := range routeNodes {
		if err := s.deleteRouteTx(ctx, tx, rid, n); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("route %d delete: %w", rid, err)
		}
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM services WHERE id = ?", serviceID)
	if err != nil {
		return fmt.Errorf("service delete: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrServiceNotFound
	}
	if err := s.markPushPending(ctx, tx, nodes...); err != nil {
		return fmt.Errorf("push marker: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for rid, n := range routeNodes {
		s.removeFromNodes(rid, n)
	}
	for _, n := range nodes {
		s.SchedulePush(n)
	}
	return nil
}

// serviceRouteIDs lists every route of the service. A short list would delete
// the service while leaving routes serving, so any scan error aborts.
func (s *Service) serviceRouteIDs(ctx context.Context, serviceID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT id FROM routes WHERE service_id = ?", serviceID)
	if err != nil {
		return nil, fmt.Errorf("service routes: %w", err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("service routes: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// serviceNodes returns every node holding a copy of any route of this service:
// the primary placement plus fan-out assignments, and every node carrying one
// of its L4 streams.
func (s *Service) serviceNodes(ctx context.Context, serviceID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT caddy_node_id FROM routes WHERE service_id = ? AND caddy_node_id IS NOT NULL
		 UNION
		 SELECT rna.node_id FROM route_node_assignments rna
		   JOIN routes r ON r.id = rna.route_id WHERE r.service_id = ?
		 UNION
		 SELECT caddy_node_id FROM stream_routes WHERE service_id = ? AND caddy_node_id IS NOT NULL`,
		serviceID, serviceID, serviceID)
	if err != nil {
		return nil, fmt.Errorf("affected nodes: %w", err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("affected nodes: %w", err)
		}
		if id != 0 {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// serviceServing reports whether the service owning routeID is active. A route
// of a suspended or terminated service must never be walked back into a serving
// status by any background path.
func (s *Service) serviceServing(ctx context.Context, routeID int64) (bool, error) {
	var status string
	err := s.DB.QueryRowContext(ctx,
		"SELECT sv.status FROM routes r JOIN services sv ON sv.id = r.service_id WHERE r.id = ?",
		routeID).Scan(&status)
	if err != nil {
		return false, err
	}
	return status == "active", nil
}
