package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

// MinPasswordLen is the shortest password accepted, in bytes.
const MinPasswordLen = 12

var (
	// ErrRecoveryAccount: no admin or super_admin has this e-mail.
	ErrRecoveryAccount = errors.New("no admin or super_admin account with this e-mail")
	// ErrRecoveryInactive: the account is disabled and Activate was not set.
	ErrRecoveryInactive = errors.New("account is inactive")
	// ErrRecoveryPassword: the new password is too short.
	ErrRecoveryPassword = errors.New("password is too short")
)

// AdminAccount is one row of the recovery command's account list.
type AdminAccount struct {
	ID     int64
	Email  string
	Role   string
	Active bool
}

// AdminRecovery is the input of RecoverAdmin.
type AdminRecovery struct {
	Email    string
	Password string
	Activate bool // also re-enable a disabled account
}

// AdminRecoveryResult describes a committed recovery. Audit is the stored
// entry, so the caller can forward it.
type AdminRecoveryResult struct {
	Account     AdminAccount
	Activated   bool
	RevokedKeys int64
	Audit       audit.Entry
}

// ListAdminAccounts returns every admin and super_admin, active or not.
func ListAdminAccounts(ctx context.Context, db *sql.DB) ([]AdminAccount, error) {
	rows, err := db.QueryContext(ctx,
		"SELECT id, email, role, is_active FROM users WHERE role IN ('admin','super_admin') ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminAccount
	for rows.Next() {
		var a AdminAccount
		if err := rows.Scan(&a.ID, &a.Email, &a.Role, &a.Active); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// recoverable applies the login form's e-mail rule: the database may match
// without accents, the lowercased addresses must be equal.
func (a AdminAccount) recoverable(email string) bool {
	return strings.ToLower(a.Email) == email && (a.Role == "admin" || a.Role == "super_admin")
}

// RecoverAdmin gives a locked-out administrator a new password and removes
// every other way into the account, in one transaction with its audit row.
// Only server-side tooling may call it: it checks no permissions.
func RecoverAdmin(ctx context.Context, db *sql.DB, in AdminRecovery) (*AdminRecoveryResult, error) {
	if len(in.Password) < MinPasswordLen {
		return nil, ErrRecoveryPassword
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	var acc AdminAccount
	err := db.QueryRowContext(ctx, "SELECT id, email, role FROM users WHERE email = ? LIMIT 1", email).
		Scan(&acc.ID, &acc.Email, &acc.Role)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !acc.recoverable(email)) {
		return nil, ErrRecoveryAccount
	}
	if err != nil {
		return nil, err
	}
	// Slow on purpose, so keep it outside the transaction.
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return nil, err
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollbackLoginTx(tx, slog.Default())
	// The first statement must be a write. It locks the row on MySQL, and on
	// SQLite a transaction that starts with a read cannot wait for the running
	// panel's writes: it fails with "database is locked" at once.
	if err := resetFactorsTx(ctx, tx, acc.ID); err != nil {
		return nil, fmt.Errorf("reset second factors: %w", err)
	}
	err = tx.QueryRowContext(ctx, "SELECT email, role, is_active FROM users WHERE id = ?", acc.ID).
		Scan(&acc.Email, &acc.Role, &acc.Active)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !acc.recoverable(email)) {
		return nil, ErrRecoveryAccount
	}
	if err != nil {
		return nil, err
	}
	if !acc.Active && !in.Activate {
		return nil, ErrRecoveryInactive
	}
	// email_verified = 0: a verified address would let any provider account with
	// the same e-mail link itself again, now without a second factor.
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, password_set = 1, is_active = 1, email_verified = 0,
		totp_pending_secret = NULL, totp_pending_exp = NULL, totp_pending_attempts = 0,
		sms_otp_pending_hash = NULL, sms_otp_pending_exp = NULL,
		email_otp_pending_hash = NULL, email_otp_pending_exp = NULL
		WHERE id = ?`, hash, acc.ID); err != nil {
		return nil, fmt.Errorf("set password: %w", err)
	}
	_, keys, err := revokeLoginMethodsTx(ctx, tx, acc.ID, true)
	if err != nil {
		return nil, fmt.Errorf("revoke login methods: %w", err)
	}
	res := &AdminRecoveryResult{Activated: !acc.Active, RevokedKeys: keys}
	acc.Active = true
	res.Account = acc
	res.Audit = audit.Entry{
		ActorType: audit.ActorSystem, Action: "admin.recovery.cli", Entity: "user", EntityID: itoa64(acc.ID),
		Meta: map[string]any{"email": acc.Email, "activated": res.Activated, "api_keys_revoked": keys},
	}
	if err := audit.WriteTx(ctx, tx, res.Audit); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}
	return res, nil
}

// resetFactorsTx removes the code-based second factors, their recovery codes
// and trusted devices.
func resetFactorsTx(ctx context.Context, tx *sql.Tx, uid int64) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET trust_generation = trust_generation + 1, totp_secret = NULL, totp_secret_enc = NULL, totp_enabled = 0,
		                  sms_otp_enabled = 0, email_otp_enabled = 0
		 WHERE id = ?`, uid); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM recovery_codes WHERE user_id = ?", uid)
	return err
}
