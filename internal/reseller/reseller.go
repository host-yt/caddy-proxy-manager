// Package reseller stores and scopes the reseller ownership layer: a reseller
// owns a set of clients (and optionally its own plans + branding) and is managed
// by a reseller-admin user who sees only that reseller's tenants. reseller_id is
// NULL for platform-direct rows, so an all-NULL DB behaves exactly as before.
package reseller

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/quota"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// ErrNotFound is returned when a reseller row does not exist.
var ErrNotFound = errors.New("reseller: not found")

// Status values for resellers.status.
const (
	StatusActive    = "active"
	StatusSuspended = "suspended"
)

// Reseller is one white-label tenant grouping. Branding fields are optional and
// fall back to the global settings branding when empty.
type Reseller struct {
	ID           int64
	Name         string
	Slug         string
	Status       string
	BrandName    string
	LogoURL      string
	SupportEmail string
	PrimaryColor string
}

// Store wraps a lazily-resolved *sql.DB (the DB may not exist pre-install).
type Store struct {
	db func() *sql.DB
}

// New returns a Store backed by the given DB accessor.
func New(db func() *sql.DB) *Store { return &Store{db: db} }

const resellerCols = "id, name, slug, status, " +
	"COALESCE(brand_name,''), COALESCE(logo_url,''), COALESCE(support_email,''), COALESCE(primary_color,'')"

func scanReseller(row interface{ Scan(...any) error }) (Reseller, error) {
	var r Reseller
	err := row.Scan(&r.ID, &r.Name, &r.Slug, &r.Status,
		&r.BrandName, &r.LogoURL, &r.SupportEmail, &r.PrimaryColor)
	return r, err
}

// Create inserts a reseller and returns its id. Slug must be unique; a duplicate
// surfaces the underlying DB error.
func (s *Store) Create(ctx context.Context, r Reseller) (int64, error) {
	db := s.db()
	if db == nil {
		return 0, errors.New("reseller: no db")
	}
	status := r.Status
	if status == "" {
		status = StatusActive
	}
	res, err := db.ExecContext(ctx,
		`INSERT INTO resellers (name, slug, status, brand_name, logo_url, support_email, primary_color)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.Name, r.Slug, status,
		nullIfEmpty(r.BrandName), nullIfEmpty(r.LogoURL), nullIfEmpty(r.SupportEmail), nullIfEmpty(r.PrimaryColor))
	if err != nil {
		return 0, fmt.Errorf("reseller: create: %w", err)
	}
	id, _ := res.LastInsertId()
	return id, nil
}

// ErrDuplicate is returned when the owner email or slug already exists.
var ErrDuplicate = errors.New("reseller: duplicate")

// CreateWithOwner atomically creates the reseller, its owner login
// (role='reseller', bound via users.reseller_id) and the owner backlink, and
// subscribes the reseller to the default "Unlimited" package. One transaction:
// a reseller never exists without a working owner account. Non-nil pol fields
// override the initial package (0 = none) and policy flags in the same tx.
func (s *Store) CreateWithOwner(ctx context.Context, r Reseller, pol PolicyPatch, ownerEmail, ownerName, ownerHash string) (resellerID, ownerUserID int64, err error) {
	db := s.db()
	if db == nil {
		return 0, 0, errors.New("reseller: no db")
	}
	status := r.Status
	if status == "" {
		status = StatusActive
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("reseller: tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var planID sql.NullInt64
	if pol.PlanID != nil {
		planID = sql.NullInt64{Int64: *pol.PlanID, Valid: *pol.PlanID > 0}
		if err := requirePackage(ctx, tx, planID.Int64); err != nil {
			return 0, 0, err
		}
	} else {
		_ = tx.QueryRowContext(ctx, `SELECT id FROM reseller_plans WHERE name = 'Unlimited'`).Scan(&planID)
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO resellers (name, slug, status, brand_name, logo_url, support_email, primary_color, reseller_plan_id,
		   overselling_allowed, can_create_plans)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Name, r.Slug, status,
		nullIfEmpty(r.BrandName), nullIfEmpty(r.LogoURL), nullIfEmpty(r.SupportEmail), nullIfEmpty(r.PrimaryColor),
		planID, pol.Overselling != nil && *pol.Overselling, pol.CanCreatePlans != nil && *pol.CanCreatePlans)
	if err != nil {
		if isDuplicate(err) {
			return 0, 0, ErrDuplicate
		}
		return 0, 0, fmt.Errorf("reseller: create: %w", err)
	}
	resellerID, _ = res.LastInsertId()

	res, err = tx.ExecContext(ctx,
		`INSERT INTO users (email, password_hash, password_set, role, full_name, is_active, reseller_id)
		 VALUES (?, ?, 1, 'reseller', ?, 1, ?)`,
		ownerEmail, ownerHash, ownerName, resellerID)
	if err != nil {
		if isDuplicate(err) {
			return 0, 0, ErrDuplicate
		}
		return 0, 0, fmt.Errorf("reseller: owner insert: %w", err)
	}
	ownerUserID, _ = res.LastInsertId()

	if _, err := tx.ExecContext(ctx,
		`UPDATE resellers SET owner_user_id = ? WHERE id = ?`, ownerUserID, resellerID); err != nil {
		return 0, 0, fmt.Errorf("reseller: owner link: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("reseller: commit: %w", err)
	}
	return resellerID, ownerUserID, nil
}

// isDuplicate detects unique-constraint violations across MySQL and SQLite.
func isDuplicate(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "Duplicate entry") || strings.Contains(msg, "UNIQUE constraint failed")
}

// Get returns one reseller by id, or ErrNotFound.
func (s *Store) Get(ctx context.Context, id int64) (Reseller, error) {
	db := s.db()
	if db == nil {
		return Reseller{}, errors.New("reseller: no db")
	}
	r, err := scanReseller(db.QueryRowContext(ctx,
		`SELECT `+resellerCols+` FROM resellers WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Reseller{}, ErrNotFound
	}
	if err != nil {
		return Reseller{}, fmt.Errorf("reseller: get: %w", err)
	}
	return r, nil
}

// List returns all resellers ordered by name.
func (s *Store) List(ctx context.Context) ([]Reseller, error) {
	db := s.db()
	if db == nil {
		return nil, nil
	}
	rows, err := db.QueryContext(ctx,
		`SELECT `+resellerCols+` FROM resellers ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("reseller: list: %w", err)
	}
	defer rows.Close()
	var out []Reseller
	for rows.Next() {
		r, err := scanReseller(rows)
		if err != nil {
			return nil, fmt.Errorf("reseller: list scan: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Update writes name, status, and branding for an existing reseller.
func (s *Store) Update(ctx context.Context, r Reseller) error {
	db := s.db()
	if db == nil {
		return errors.New("reseller: no db")
	}
	res, err := db.ExecContext(ctx,
		`UPDATE resellers SET name=?, status=?, brand_name=?, logo_url=?, support_email=?, primary_color=?
		 WHERE id=?`,
		r.Name, r.Status,
		nullIfEmpty(r.BrandName), nullIfEmpty(r.LogoURL), nullIfEmpty(r.SupportEmail), nullIfEmpty(r.PrimaryColor),
		r.ID)
	if err != nil {
		return fmt.Errorf("reseller: update: %w", err)
	}
	return mustMatch(ctx, db, res, "resellers", r.ID)
}

// SetStatus flips a reseller between active and suspended.
func (s *Store) SetStatus(ctx context.Context, id int64, status string) error {
	db := s.db()
	if db == nil {
		return errors.New("reseller: no db")
	}
	res, err := db.ExecContext(ctx, `UPDATE resellers SET status=? WHERE id=?`, status, id)
	if err != nil {
		return fmt.Errorf("reseller: set status: %w", err)
	}
	return mustMatch(ctx, db, res, "resellers", id)
}

// Delete removes a reseller. Owned clients/plans/users have their
// reseller_id reset to NULL explicitly in this transaction (HPG-016): the
// MySQL->SQLite migration transform has no equivalent for ADD CONSTRAINT
// (SQLite can't add a FK to an existing table without a full rebuild), so
// SQLite installs never got the ON DELETE SET NULL this used to rely on and
// would otherwise leave reseller_id pointing at a deleted row. Doing it here
// instead makes MySQL and SQLite behave identically and stops depending on
// the FK at all.
func (s *Store) Delete(ctx context.Context, id int64) error {
	db := s.db()
	if db == nil {
		return errors.New("reseller: no db")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("reseller: delete: %w", err)
	}
	// Confine the bound users FIRST: an admin-role binding must not fall out
	// as a bare unrestricted platform admin the moment its reseller disappears.
	// A support user stays support (read-only); promoting it to admin would
	// hand it write access to any clients still assigned to it.
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET role = CASE WHEN role = 'support' THEN 'support' ELSE 'admin' END, is_restricted=1
		 WHERE reseller_id=? AND role IN ('reseller','admin','support')`,
		id); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("reseller: delete confine: %w", err)
	}
	for _, stmt := range []string{
		// Invalidate every bound user's sessions atomically with the unbinding,
		// so a failed best-effort revocation afterwards cannot leave a session
		// that still carries the deleted reseller's identity.
		`UPDATE users SET auth_epoch = auth_epoch + 1 WHERE reseller_id = ?`,
		`UPDATE clients SET reseller_id = NULL WHERE reseller_id = ?`,
		`UPDATE plans SET reseller_id = NULL WHERE reseller_id = ?`,
		`UPDATE users SET reseller_id = NULL WHERE reseller_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, stmt, id); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("reseller: delete relation cleanup: %w", err)
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM resellers WHERE id=?`, id)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("reseller: delete: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		_ = tx.Rollback()
		return ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("reseller: delete commit: %w", err)
	}
	return nil
}

// ClientIDs returns the client ids owned by a reseller. This is the source of a
// reseller-admin's scope - never trust a model/request-supplied id.
func (s *Store) ClientIDs(ctx context.Context, resellerID int64) ([]int64, error) {
	db := s.db()
	if db == nil {
		return nil, nil
	}
	rows, err := db.QueryContext(ctx,
		`SELECT id FROM clients WHERE reseller_id = ?`, resellerID)
	if err != nil {
		return nil, fmt.Errorf("reseller: client ids: %w", err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("reseller: client ids scan: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// IsActive reports whether reseller id exists and is active. Suspension revokes
// sessions, but a user can sign in again with the same reseller binding, so
// every decision that grants tenant management from that binding checks this.
// Fails closed: a missing row or a lookup error is not active.
func IsActive(ctx context.Context, db *sql.DB, id int64) bool {
	if db == nil || id <= 0 {
		return false
	}
	var status string
	if err := db.QueryRowContext(ctx, `SELECT status FROM resellers WHERE id = ?`, id).Scan(&status); err != nil {
		return false
	}
	return status == StatusActive
}

// ResellerIDForUser returns the reseller a user belongs to. ok is false when the
// user is not tied to any reseller (platform admin / regular client).
func (s *Store) ResellerIDForUser(ctx context.Context, userID int64) (id int64, ok bool, err error) {
	db := s.db()
	if db == nil {
		return 0, false, nil
	}
	var rid sql.NullInt64
	e := db.QueryRowContext(ctx, `SELECT reseller_id FROM users WHERE id = ?`, userID).Scan(&rid)
	if errors.Is(e, sql.ErrNoRows) {
		return 0, false, nil
	}
	if e != nil {
		return 0, false, fmt.Errorf("reseller: user lookup: %w", e)
	}
	if !rid.Valid {
		return 0, false, nil
	}
	return rid.Int64, true, nil
}

// AssignClient sets (or clears, when resellerID is nil) the owning reseller of a
// client. Clearing returns the client to platform-direct ownership.
func (s *Store) AssignClient(ctx context.Context, clientID int64, resellerID *int64) (retErr error) {
	db := s.db()
	if db == nil {
		return errors.New("reseller: no db")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			retErr = errors.Join(retErr, err)
		}
	}()
	// Serialize transfers with service attachment and destination creates.
	var current sql.NullInt64
	if err := tx.QueryRowContext(ctx, //nolint:gosec // Fixed dialect lock clause.
		"SELECT reseller_id FROM clients WHERE id=?"+store.ForUpdate(), clientID).Scan(&current); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	var change quota.Change
	if resellerID != nil && *resellerID != current.Int64 {
		change, err = quota.LockChange(ctx, tx, *resellerID, true)
		if err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE clients SET reseller_id = ? WHERE id = ?`, resellerID, clientID); err != nil {
		return fmt.Errorf("reseller: assign client: %w", err)
	}
	var incompatible int
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM services s JOIN plans p ON p.id=s.plan_id
		 WHERE s.client_id=c.id AND p.reseller_id IS NOT NULL
		   AND (c.reseller_id IS NULL OR c.reseller_id<>p.reseller_id))
		 FROM clients c WHERE c.id=?`, clientID).Scan(&incompatible); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if incompatible != 0 {
		return ErrForeignPlan
	}
	if err := change.Check(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ErrForeignPlan prevents a service from depending on a different reseller.
var ErrForeignPlan = errors.New("change services to a global plan before transferring this client")

// LockClientPlan serializes service attachment with changes to client ownership.
func LockClientPlan(ctx context.Context, tx *sql.Tx, clientID, planID, actorReseller int64) (int64, error) {
	var owner, planOwner sql.NullInt64
	if err := tx.QueryRowContext(ctx, //nolint:gosec // Fixed dialect lock clause.
		`SELECT c.reseller_id, p.reseller_id FROM clients c JOIN plans p ON p.id=?
		 WHERE c.id=?`+store.ForUpdate(), planID, clientID).Scan(&owner, &planOwner); err != nil {
		return 0, err
	}
	if (planOwner.Valid && planOwner != owner) || (actorReseller != 0 && actorReseller != owner.Int64) {
		return 0, ErrForeignPlan
	}
	return owner.Int64, nil
}

// AssignAdmin sets (or clears, when resellerID is nil) a user's owning reseller,
// turning them into (or back from) a reseller-admin. Caller MUST revoke the
// user's live sessions after this - a cached Session.ResellerID bypasses the
// route boundary until it expires otherwise.
func (s *Store) AssignAdmin(ctx context.Context, userID int64, resellerID *int64) error {
	db := s.db()
	if db == nil {
		return errors.New("reseller: no db")
	}
	return AssignAdminTx(ctx, db, userID, resellerID)
}

// execer is the *sql.DB / *sql.Tx subset AssignAdminTx needs, so the scope
// change can join the caller's transaction with the role and epoch updates.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// AssignAdminTx sets users.reseller_id inside the caller's transaction. The
// scope, the role and the epoch bump must commit together: a committed scope
// with an unchanged role and epoch leaves an open session unconfined.
func AssignAdminTx(ctx context.Context, ex execer, userID int64, resellerID *int64) error {
	res, err := ex.ExecContext(ctx,
		`UPDATE users SET reseller_id = ? WHERE id = ?`, resellerID, userID)
	if err != nil {
		return fmt.Errorf("reseller: assign admin: %w", err)
	}
	return mustMatch(ctx, ex, res, "users", userID)
}

// mustMatch turns an UPDATE that found no row into ErrNotFound.
func mustMatch(ctx context.Context, q quota.Querier, res sql.Result, table string, id int64) error {
	ok, err := store.Matched(ctx, q, res, table, id)
	if err != nil {
		return fmt.Errorf("reseller: %s lookup: %w", table, err)
	}
	if !ok {
		return ErrNotFound
	}
	return nil
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// UserIDsFor materialises the reseller's user ids and closes the cursor before
// returning: callers write to users next, and SQLite has one connection. An
// enumeration failure is an error, never an empty list - "nobody to revoke"
// and "could not tell" must not look the same to a suspension path.
func UserIDsFor(ctx context.Context, db *sql.DB, resellerID int64) ([]int64, error) {
	if db == nil {
		return nil, errors.New("reseller: no db")
	}
	rows, err := db.QueryContext(ctx, `SELECT id FROM users WHERE reseller_id = ?`, resellerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
