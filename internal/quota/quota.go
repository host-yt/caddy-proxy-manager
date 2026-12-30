// Package quota enforces a reseller's aggregate package limits (reseller_plans)
// at the create surfaces: clients, services (subscriptions) and routes (domains).
// It is a business limit, not a security boundary - tenant isolation lives in
// adminscope. Platform-direct resources (reseller_id NULL) are never limited.
//
// Overselling semantics (per-reseller flag, WHM-style):
//   - OFF (default): capacity is ALLOCATED at service-create - the sum of the
//     attached plans' max_domains must fit max_domains_total.
//   - ON: allocation is unchecked.
//
// In both modes route creation also enforces the REAL route count.
package quota

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// Service resolves and enforces reseller package limits. Write checks use
// the supplied transaction and enforce limits even with a nil receiver.
type Service struct {
	DB func() *sql.DB
}

// Typed errors so handlers/API can map them to friendly 4xx messages.
var (
	ErrClientQuota  = errors.New("reseller quota: client limit reached")
	ErrServiceQuota = errors.New("reseller quota: service limit reached")
	ErrDomainQuota  = errors.New("reseller quota: domain limit reached")
)

// limits is the resolved package + policy for one reseller.
type limits struct {
	maxClients  int
	maxServices int
	maxDomains  int
	overselling bool
}

// limitsFor resolves the reseller's package. ok=false means "not limited"
// (no reseller, or no package subscribed - the Unlimited backfill covers
// normal installs, so a missing package behaves as unlimited, never bricks).
func (s *Service) limitsFor(ctx context.Context, resellerID int64) (limits, bool, error) {
	if resellerID == 0 || s == nil || s.DB == nil {
		return limits{}, false, nil
	}
	db := s.DB()
	if db == nil {
		return limits{}, false, nil
	}
	return limitsOn(ctx, db, resellerID)
}

// Querier is satisfied by *sql.DB and *sql.Tx, so a check can run inside the
// caller's transaction and see the rows it has locked.
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// limitsOn locks the reseller row: inside the caller's transaction this
// serializes concurrent creates so a count stays binding until commit.
func limitsOn(ctx context.Context, db Querier, resellerID int64) (limits, bool, error) {
	if resellerID == 0 {
		return limits{}, false, nil
	}
	var l limits
	var planID sql.NullInt64
	err := db.QueryRowContext(ctx,
		`SELECT r.reseller_plan_id, COALESCE(r.overselling_allowed,0)
		 FROM resellers r WHERE r.id=?`+store.ForUpdate(), resellerID).Scan(&planID, &l.overselling)
	if errors.Is(err, sql.ErrNoRows) {
		return limits{}, false, nil
	}
	if err != nil {
		return limits{}, false, fmt.Errorf("quota: reseller lookup: %w", err)
	}
	if !planID.Valid {
		return limits{}, false, nil
	}
	err = db.QueryRowContext(ctx,
		`SELECT max_clients, max_services_total, max_domains_total
		 FROM reseller_plans WHERE id=?`+store.ForUpdate(), planID.Int64).Scan(&l.maxClients, &l.maxServices, &l.maxDomains)
	if errors.Is(err, sql.ErrNoRows) {
		return limits{}, false, nil
	}
	if err != nil {
		return limits{}, false, fmt.Errorf("quota: plan lookup: %w", err)
	}
	return l, true, nil
}

// CanCreateClient gates adding one more client under the reseller. db must be
// the transaction that then inserts the client (see CanCreateRoute).
func (s *Service) CanCreateClient(ctx context.Context, db Querier, resellerID int64) error {
	if db == nil {
		return nil
	}
	l, ok, err := limitsOn(ctx, db, resellerID)
	if err != nil || !ok || l.maxClients <= 0 {
		return err
	}
	var n int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM clients WHERE reseller_id=?`, resellerID).Scan(&n); err != nil {
		return fmt.Errorf("quota: client count: %w", err)
	}
	if n >= l.maxClients {
		return ErrClientQuota
	}
	return nil
}

// NULL exempts only the platform hosts plans created by ensureAdminPlan.
// Match their exact names even under MySQL's case-insensitive collation
// (see migration 00185). Rebuild the collision suffix as a positive decimal
// so padded or nonnumeric lookalikes still count. Zero is unlimited.
const planAllocationSQL = `CASE
	WHEN p.reseller_id IS NULL AND p.kind='npm'
	 AND (HEX(p.name) IN (HEX('_admin-self'), HEX(CONCAT('_admin-self-', p.node_group_id)))
	      OR (p.node_group_id > 0 AND p.name LIKE '_admin-self-0-%'
	          AND HEX(p.name) = HEX(CONCAT('_admin-self-0-', p.node_group_id, '-',
	              GREATEST(1, CAST(SUBSTRING_INDEX(p.name, '-', -1) AS SIGNED INTEGER))))))
	THEN NULL
	WHEN p.max_domains < 0 THEN 0 ELSE p.max_domains END`

const allocationSumSQL = `COALESCE(SUM(` + planAllocationSQL + `),0)`

const serviceUsageSQL = `SELECT COUNT(*), ` + allocationSumSQL + `,
	COUNT(CASE WHEN ` + planAllocationSQL + `=0 THEN 1 END)
	FROM services s LEFT JOIN plans p ON p.id=s.plan_id`

func planAllocation(ctx context.Context, db Querier, planID int64) (sql.NullInt64, error) {
	var alloc sql.NullInt64
	err := db.QueryRowContext(ctx, `SELECT `+planAllocationSQL+` FROM plans p WHERE p.id=?`, planID).Scan(&alloc)
	if err != nil {
		return alloc, fmt.Errorf("quota: plan alloc: %w", err)
	}
	return alloc, nil
}

// CanCreateService gates adding one more subscription. planID is the service
// plan being attached; without overselling its max_domains allocation must fit
// the package's aggregate domain capacity. db must be the transaction that
// then inserts the service.
func (s *Service) CanCreateService(ctx context.Context, db Querier, resellerID, planID int64) error {
	if db == nil {
		return nil
	}
	l, ok, err := limitsOn(ctx, db, resellerID)
	if err != nil || !ok {
		return err
	}
	if l.maxServices > 0 {
		var n int
		if err := db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM services sv JOIN clients c ON c.id = sv.client_id
			 WHERE c.reseller_id=?`, resellerID).Scan(&n); err != nil {
			return fmt.Errorf("quota: service count: %w", err)
		}
		if n >= l.maxServices {
			return ErrServiceQuota
		}
	}
	if !l.overselling && l.maxDomains > 0 {
		alloc, err := planAllocation(ctx, db, planID)
		if err != nil || !alloc.Valid {
			return err
		}
		if alloc.Int64 == 0 {
			return ErrDomainQuota
		}
		return checkAllocationIncrease(ctx, db, resellerID, alloc.Int64, l.maxDomains)
	}
	return nil
}

// Change compares the destination's usage on either side of an edit. A
// package downgrade must not block writes that leave usage flat or lower.
type Change struct {
	rid      int64
	transfer bool
	limits   limits
	before   consumption
}

type consumption struct {
	clients, services, routes int64
	allocated, unlimited      int64
}

func (u *consumption) loadServices(ctx context.Context, db Querier, resellerID int64) error {
	return db.QueryRowContext(ctx, serviceUsageSQL+`
		JOIN clients c ON c.id=s.client_id
		WHERE c.reseller_id=?`, resellerID).Scan(&u.services, &u.allocated, &u.unlimited)
}

// An unlimited subscription leaves no room for growth under a finite cap.
func checkAllocationIncrease(ctx context.Context, db Querier, resellerID, increase int64, cap int) error {
	var u consumption
	if err := u.loadServices(ctx, db, resellerID); err != nil {
		return fmt.Errorf("quota: allocation sum: %w", err)
	}
	if u.unlimited > 0 || increase > int64(cap)-u.allocated {
		return ErrDomainQuota
	}
	return nil
}

// LockChange must precede any snapshot read in the transaction. Only transfers
// can increase the actual client, service and route counts.
func LockChange(ctx context.Context, tx *sql.Tx, rid int64, transfer bool) (Change, error) {
	l, ok, err := limitsOn(ctx, tx, rid)
	if err != nil || !ok {
		return Change{}, err
	}
	if !transfer {
		l.maxClients, l.maxServices = 0, 0
		if l.overselling || l.maxDomains == 0 {
			return Change{}, nil
		}
	}
	c := Change{rid: rid, limits: l, transfer: transfer}
	c.before, err = c.usage(ctx, tx)
	return c, err
}

// PlanChanges tracks the resellers whose subscriptions use an edited plan.
type PlanChanges []Change

// LockPlanChanges locks the plan against new attachments and its clients
// against transfers, including platform-direct clients. Lock all affected
// resellers and packages before the first MySQL usage read fixes the snapshot.
func LockPlanChanges(ctx context.Context, tx *sql.Tx, planID int64) (PlanChanges, error) {
	const base = `SELECT DISTINCT COALESCE(r.id,0), COALESCE(r.overselling_allowed,0), COALESCE(rp.max_domains_total,0)
		FROM plans p
		LEFT JOIN services s ON s.plan_id=p.id
		LEFT JOIN clients c ON c.id=s.client_id
		LEFT JOIN resellers r ON r.id=c.reseller_id
		LEFT JOIN reseller_plans rp ON rp.id=r.reseller_plan_id
		WHERE p.id=?`
	query := base
	if store.ForUpdate() != "" {
		query = base + " FOR UPDATE"
	}
	rows, err := tx.QueryContext(ctx, query, planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var changes PlanChanges
	for rows.Next() {
		var c Change
		if err := rows.Scan(&c.rid, &c.limits.overselling, &c.limits.maxDomains); err != nil {
			return nil, err
		}
		if !c.limits.overselling && c.limits.maxDomains > 0 {
			changes = append(changes, c)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range changes {
		changes[i].before, err = changes[i].usage(ctx, tx)
		if err != nil {
			return nil, err
		}
	}
	return changes, nil
}

// Check verifies every affected reseller after the plan update, before commit.
func (changes PlanChanges) Check(ctx context.Context, tx *sql.Tx) error {
	for _, c := range changes {
		if err := c.Check(ctx, tx); err != nil {
			return err
		}
	}
	return nil
}

func (c Change) usage(ctx context.Context, tx *sql.Tx) (consumption, error) {
	var u consumption
	if c.limits.maxClients > 0 {
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM clients WHERE reseller_id=?", c.rid).Scan(&u.clients); err != nil {
			return u, err
		}
	}
	if c.limits.maxServices > 0 || (c.limits.maxDomains > 0 && !c.limits.overselling) {
		if err := u.loadServices(ctx, tx, c.rid); err != nil {
			return u, err
		}
	}
	if c.transfer && c.limits.maxDomains > 0 {
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM routes r JOIN services s ON s.id=r.service_id
			JOIN clients c ON c.id=s.client_id WHERE c.reseller_id=?`, c.rid).Scan(&u.routes)
		if err != nil {
			return u, err
		}
	}
	return u, nil
}

// Check runs after the edit, before commit.
func (c Change) Check(ctx context.Context, tx *sql.Tx) error {
	if c.rid == 0 {
		return nil
	}
	after, err := c.usage(ctx, tx)
	if err != nil {
		return err
	}
	exceeds := func(before, after int64, cap int) bool {
		return cap > 0 && after > before && after > int64(cap)
	}
	l, b := c.limits, c.before
	if exceeds(b.clients, after.clients, l.maxClients) {
		return ErrClientQuota
	}
	if exceeds(b.services, after.services, l.maxServices) {
		return ErrServiceQuota
	}
	if exceeds(b.routes, after.routes, l.maxDomains) {
		return ErrDomainQuota
	}
	// Removing unlimited capacity is a reduction even if the finite sum grows.
	if !l.overselling && l.maxDomains > 0 {
		growing := after.unlimited > b.unlimited ||
			(after.unlimited == b.unlimited && after.allocated > b.allocated)
		if growing && (after.unlimited > 0 || after.allocated > int64(l.maxDomains)) {
			return ErrDomainQuota
		}
	}
	return nil
}

// CanChangeClientPlan gates repointing every service of a client at newPlanID.
// Without overselling the reallocated capacity (all of the client's services on
// the new plan, plus every other client's current allocation) must still fit the
// package's aggregate domain cap. db must be the transaction that then
// repoints the services.
func (s *Service) CanChangeClientPlan(ctx context.Context, db Querier, resellerID, clientID, newPlanID int64) error {
	if db == nil {
		return nil
	}
	l, ok, err := limitsOn(ctx, db, resellerID)
	if err != nil || !ok || l.overselling || l.maxDomains <= 0 {
		return err
	}
	alloc, err := planAllocation(ctx, db, newPlanID)
	if err != nil || !alloc.Valid {
		return err
	}
	var moving, previous, unlimited int64
	if err := db.QueryRowContext(ctx,
		serviceUsageSQL+` WHERE s.client_id=?`,
		clientID).Scan(&moving, &previous, &unlimited); err != nil {
		return fmt.Errorf("quota: service count: %w", err)
	}
	if alloc.Int64 == 0 {
		if moving == unlimited {
			return nil
		}
		return ErrDomainQuota
	}
	// The finite sum must remain representable for subsequent usage reads.
	if moving > math.MaxInt64/alloc.Int64 {
		return ErrDomainQuota
	}
	replacement := moving * alloc.Int64
	if unlimited > 0 || replacement <= previous {
		return nil
	}
	return checkAllocationIncrease(ctx, db, resellerID, replacement-previous, l.maxDomains)
}

// CanCreateRoute gates adding one more domain (route) to serviceID against the
// REAL reseller-wide route count, whatever the plan kind or overselling mode.
// Allocation alone does not bound real usage: internal hosts plans are never
// allocated, and a client downgraded to a smaller plan keeps its routes.
//
// q is the caller's transaction: the count is only binding while the caller
// holds the reseller row lock (see routes.Service.Create), otherwise parallel
// creates all see the same last free slot.
func (s *Service) CanCreateRoute(ctx context.Context, db Querier, resellerID, _ int64) error {
	if db == nil {
		return nil
	}
	l, ok, err := limitsOn(ctx, db, resellerID)
	if err != nil || !ok || l.maxDomains <= 0 {
		return err
	}
	var n int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM routes rt
		 JOIN services sv ON sv.id = rt.service_id
		 JOIN clients c ON c.id = sv.client_id
		 WHERE c.reseller_id=?`, resellerID).Scan(&n); err != nil {
		return fmt.Errorf("quota: route count: %w", err)
	}
	if n >= l.maxDomains {
		return ErrDomainQuota
	}
	return nil
}

// ResellerOfClient resolves which reseller (if any) owns a client. 0 = none.
func (s *Service) ResellerOfClient(ctx context.Context, clientID int64) (int64, error) {
	if s == nil || s.DB == nil {
		return 0, nil
	}
	db := s.DB()
	if db == nil || clientID == 0 {
		return 0, nil
	}
	var rid sql.NullInt64
	err := db.QueryRowContext(ctx,
		`SELECT reseller_id FROM clients WHERE id=?`, clientID).Scan(&rid)
	if errors.Is(err, sql.ErrNoRows) || !rid.Valid {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("quota: client reseller: %w", err)
	}
	return rid.Int64, nil
}

// Usage summarizes consumption vs limits for dashboards. Max* of 0 = unlimited.
type Usage struct {
	Clients, MaxClients   int
	Services, MaxServices int
	Domains, MaxDomains   int
	Overselling           bool
	Limited               bool // false = no package (unlimited)
}

// UsageFor reports current consumption for a reseller dashboard.
func (s *Service) UsageFor(ctx context.Context, resellerID int64) (Usage, error) {
	var u Usage
	l, ok, err := s.limitsFor(ctx, resellerID)
	if err != nil {
		return u, err
	}
	u.Limited, u.Overselling = ok, l.overselling
	u.MaxClients, u.MaxServices, u.MaxDomains = l.maxClients, l.maxServices, l.maxDomains
	db := s.DB()
	if db == nil {
		return u, nil
	}
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM clients WHERE reseller_id=?`, resellerID).Scan(&u.Clients)
	_ = db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM services sv JOIN clients c ON c.id=sv.client_id WHERE c.reseller_id=?`,
		resellerID).Scan(&u.Services)
	_ = db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM routes rt JOIN services sv ON sv.id=rt.service_id
		 JOIN clients c ON c.id=sv.client_id WHERE c.reseller_id=?`, resellerID).Scan(&u.Domains)
	return u, nil
}
