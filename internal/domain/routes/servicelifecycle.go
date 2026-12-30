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

// These statuses always suspend. A verified pending_dns route can also still
// receive traffic while its DNS is being rechecked.
var servingStatuses = []any{"active", "dns_ok", "pending_ssl"}

// SuspendService stops serving every route of the service and records that the
// service, not an operator, disabled them. Route rows are never deleted.
func (s *Service) SuspendService(ctx context.Context, serviceID int64) error {
	return s.setServiceState(ctx, serviceID, "suspended", nil)
}

// BillingReference identifies a subscription within its original client.
type BillingReference struct {
	ClientID int64
	Ref      string
}

func (s *Service) SuspendBillingService(ctx context.Context, serviceID int64, ref BillingReference) error {
	return s.setServiceState(ctx, serviceID, "suspended", &ref)
}

func checkBillingRef(ctx context.Context, tx *sql.Tx, id int64, ref *BillingReference) error {
	if ref == nil {
		return nil
	}
	// IDs can be reused and references are only unique within one client.
	if ref.ClientID <= 0 || ref.Ref == "" {
		return ErrServiceNotFound
	}
	var current string
	err := tx.QueryRowContext(ctx,
		"SELECT COALESCE(external_reference,'') FROM services WHERE id=? AND client_id=?"+store.ForUpdate(),
		id, ref.ClientID).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && current != ref.Ref) {
		return ErrServiceNotFound
	}
	return err
}

// ResumeService puts a suspended service back to active and re-enables only the
// routes SuspendService disabled - a route an operator disabled by hand stays
// disabled.
func (s *Service) ResumeService(ctx context.Context, serviceID int64) error {
	return s.setServiceState(ctx, serviceID, "active", nil)
}

// TerminateService is the terminal form of suspend: routes stop serving and
// resume can never bring them back, but their definitions survive so an
// operator can still inspect or export them.
func (s *Service) TerminateService(ctx context.Context, serviceID int64) error {
	return s.setServiceState(ctx, serviceID, "terminated", nil)
}

// setServiceState is the whole contract: one transaction for the service row
// and its routes, one computation of every affected node, one push per node
// after commit.
func (s *Service) setServiceState(ctx context.Context, serviceID int64, target string, ref *BillingReference) error {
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

	if err := checkBillingRef(ctx, tx, serviceID, ref); err != nil {
		return err
	}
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
		// Only what the suspend disabled. The route trigger advances
		// telemetry_since when a verified route becomes eligible again.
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
			  WHERE service_id = ? AND (status IN (?, ?, ?) OR (status = 'pending_dns' AND domain_verified = 1))`, args...); err != nil {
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
// serving it. Routes share Delete's cleanup and counter updates. The
// service's streams cascade with its row, so their nodes get a push marker in
// the same transaction. Every service delete (panel, bulk, REST, FOSSBilling)
// calls this; a bare DELETE FROM services would leave listeners deployed.
func (s *Service) DeleteService(ctx context.Context, serviceID int64) error {
	return s.deleteService(ctx, serviceID, nil)
}

func (s *Service) DeleteBillingService(ctx context.Context, serviceID int64, ref BillingReference) error {
	return s.deleteService(ctx, serviceID, &ref)
}

func (s *Service) deleteService(ctx context.Context, serviceID int64, ref *BillingReference) error {
	if s == nil || s.DB == nil {
		return errors.New("route service not ready")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	deleted := serviceDeletions{routes: make(map[int64][]int64)}
	if err := checkBillingRef(ctx, tx, serviceID, ref); err != nil {
		return err
	}
	if err := deleteServiceTx(ctx, tx, serviceID, &deleted); err != nil {
		return err
	}
	return s.commitDeletions(ctx, tx, deleted)
}

// DeleteClient requires the same client login that passed the caller's checks.
func (s *Service) DeleteClient(ctx context.Context, clientID, userID int64, email string) error {
	if clientID <= 0 {
		return sql.ErrNoRows
	}
	return s.deleteUser(ctx, userID, clientID, "client", email)
}

// DeleteUser includes any self-provisioned client owned by a staff login.
func (s *Service) DeleteUser(ctx context.Context, userID int64, role, email string) error {
	return s.deleteUser(ctx, userID, 0, role, email)
}

func (s *Service) deleteUser(ctx context.Context, userID, expectedClient int64, role, email string) error {
	if s == nil || s.DB == nil {
		return errors.New("route service not ready")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var currentEmail string
	//nolint:gosec // ForUpdate adds only the driver's fixed lock clause.
	if err := tx.QueryRowContext(ctx,
		"SELECT email FROM users WHERE id = ? AND role = ?"+store.ForUpdate(), userID, role).Scan(&currentEmail); err != nil {
		return err
	}
	if currentEmail != email {
		return sql.ErrNoRows
	}
	var clientID int64
	//nolint:gosec // ForUpdate adds only the driver's fixed lock clause.
	err = tx.QueryRowContext(ctx, "SELECT id FROM clients WHERE user_id = ?"+store.ForUpdate(), userID).Scan(&clientID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if expectedClient != 0 && clientID != expectedClient {
		return sql.ErrNoRows
	}
	deleted := serviceDeletions{routes: make(map[int64][]int64)}
	if clientID != 0 {
		// The client lock prevents new peers joining the cascade after this read.
		deleted.tunnelIPs, err = lockedTunnelIPs(ctx, tx, clientID)
		if err != nil {
			return err
		}
		ids, err := lockedIDs(ctx, tx, "SELECT id FROM services WHERE client_id = ? ORDER BY id", clientID)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := deleteServiceTx(ctx, tx, id, &deleted); err != nil {
				return err
			}
		}
	}
	// Neither table has a cascading foreign key to users.
	for _, q := range []string{
		"DELETE FROM email_verifications WHERE user_id = ?",
		"DELETE FROM idempotency_keys WHERE user_id = ?",
	} {
		if _, err := tx.ExecContext(ctx, q, userID); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM users WHERE id = ? AND role = ?", userID, role)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return sql.ErrNoRows
	}
	return s.commitDeletions(ctx, tx, deleted)
}

type serviceDeletions struct {
	routes      map[int64][]int64
	streamNodes []int64
	tunnelIPs   map[int64][]string
}

func lockedTunnelIPs(ctx context.Context, tx *sql.Tx, clientID int64) (map[int64][]string, error) {
	//nolint:gosec // ForUpdate adds only the driver's fixed lock clause.
	rows, err := tx.QueryContext(ctx,
		"SELECT node_id, assigned_ip FROM customer_wg_peer WHERE client_id = ?"+store.ForUpdate(), clientID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	ips := make(map[int64][]string)
	for rows.Next() {
		var nodeID int64
		var ip string
		if err := rows.Scan(&nodeID, &ip); err != nil {
			return nil, err
		}
		ips[nodeID] = append(ips[nodeID], ip)
	}
	return ips, rows.Err()
}

// Lock the parent before enumerating children so a concurrent insert cannot
// cascade away without releasing its slot. Push only after the outer commit.
func deleteServiceTx(ctx context.Context, tx *sql.Tx, serviceID int64, deleted *serviceDeletions) error {
	var id int64
	//nolint:gosec // ForUpdate adds only the driver's fixed lock clause.
	err := tx.QueryRowContext(ctx, "SELECT id FROM services WHERE id = ?"+store.ForUpdate(), serviceID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrServiceNotFound
	}
	if err != nil {
		return err
	}
	ids, err := lockedIDs(ctx, tx, "SELECT id FROM routes WHERE service_id = ? ORDER BY id", serviceID)
	if err != nil {
		return err
	}
	nodes, err := lockedIDs(ctx, tx,
		"SELECT caddy_node_id FROM stream_routes WHERE service_id = ? AND caddy_node_id IS NOT NULL", serviceID)
	if err != nil {
		return err
	}
	deleted.streamNodes = append(deleted.streamNodes, nodes...)
	for _, rid := range ids {
		n, err := routeNodes(ctx, tx, 0, rid)
		if err != nil {
			return err
		}
		if err := deleteRouteTx(ctx, tx, rid, n); err != nil {
			return fmt.Errorf("route %d delete: %w", rid, err)
		}
		deleted.routes[rid] = n
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM services WHERE id = ?", serviceID)
	if err != nil {
		return fmt.Errorf("service delete: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrServiceNotFound
	}
	return nil
}

func (s *Service) commitDeletions(ctx context.Context, tx *sql.Tx, deleted serviceDeletions) error {
	slots := make(nodeReleases)
	for _, id := range deleted.streamNodes {
		slots[id] = 0
	}
	for id := range deleted.tunnelIPs {
		slots[id] = 0
	}
	for _, peers := range deleted.routes {
		slots.add(peers)
	}
	nodes, err := slots.apply(ctx, tx)
	if err != nil {
		return err
	}
	// slots.apply returns nodes in lock order. HoldTunnelIPs also marks the
	// push, including when a node hosts both routes and tunnels.
	for _, id := range nodes {
		if ips := deleted.tunnelIPs[id]; len(ips) > 0 {
			if err := s.HoldTunnelIPs(ctx, tx, id, ips); err != nil {
				return fmt.Errorf("hold tunnel IPs: %w", err)
			}
		} else if err := s.markPushPending(ctx, tx, id); err != nil {
			return fmt.Errorf("push marker: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if s.IncrementalPush && store.Driver() != "sqlite3" {
		for rid, peers := range deleted.routes {
			s.removeFromNodes(rid, peers)
		}
	}
	for _, n := range nodes {
		s.SchedulePush(n)
	}
	return nil
}

func lockedIDs(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]int64, error) {
	//nolint:gosec // All callers pass literal SELECTs and ForUpdate supplies a fixed suffix.
	rows, err := tx.QueryContext(ctx, query+store.ForUpdate(), args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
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
