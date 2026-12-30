package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// ResetTokenTTL is how long a password reset link stays valid.
const ResetTokenTTL = 30 * time.Minute

var ErrResetTokenInvalid = errors.New("reset token invalid or expired")

// CreateResetTokenIfDue serializes public requests per account even without Redis.
// A recent link returns an empty token so the response can stay generic.
func CreateResetTokenIfDue(ctx context.Context, db *sql.DB, userID int64, email, ip string) (token string, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, rollbackErr)
		}
	}()

	current, err := LockEmailTx(ctx, tx, userID)
	if err != nil || current != email {
		return "", err
	}
	var id int64
	//nolint:gosec // DateSub uses a fixed one-minute interval. The user ID is bound.
	err = tx.QueryRowContext(ctx,
		"SELECT id FROM password_resets WHERE user_id = ? AND created_at > "+store.DateSub(1, "MINUTE")+" LIMIT 1", userID,
	).Scan(&id)
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	token, err = CreateResetToken(ctx, tx, userID, ip)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

// CreateResetToken issues a one-time reset token for userID. Returns the
// plaintext token (only shown in the email) and stores its sha256 hash.
func CreateResetToken(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, userID int64, ip string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	plain := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(plain))
	hashHex := hex.EncodeToString(sum[:])
	var ipVal sql.NullString
	if ip != "" {
		ipVal = sql.NullString{String: ip, Valid: true}
	}
	// Expiry is computed DB-side so it shares a clock and timezone with the
	// 'expires_at > NOW()' check in ConsumeResetToken. A Go-side UTC timestamp
	// makes every token look already-expired wherever the DB server runs ahead
	// of UTC (a CEST server expires a 30-minute token 90 minutes before issue).
	if _, err := db.ExecContext(ctx,
		"INSERT INTO password_resets (user_id, token_hash, expires_at, ip) VALUES (?, ?, "+
			store.DateAddSecondsParam()+", ?)",
		userID, hashHex, int(ResetTokenTTL/time.Second), ipVal,
	); err != nil {
		return "", fmt.Errorf("insert reset: %w", err)
	}
	return plain, nil
}

// ConsumeResetToken verifies the token, marks it used, and returns the user_id.
func ConsumeResetToken(ctx context.Context, db *sql.DB, plain string) (uid int64, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, rollbackErr)
		}
	}()
	uid, err = ConsumeResetTokenTx(ctx, tx, plain)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return uid, nil
}

// ConsumeResetTokenTx keeps the link and the password change in one transaction.
func ConsumeResetTokenTx(ctx context.Context, tx *sql.Tx, plain string) (int64, error) {
	sum := sha256.Sum256([]byte(plain))
	hashHex := hex.EncodeToString(sum[:])
	var userID int64
	//nolint:gosec // ForUpdate adds only the dialect's fixed locking clause.
	err := tx.QueryRowContext(ctx,
		"SELECT u.id FROM users u JOIN password_resets p ON p.user_id = u.id "+
			"WHERE p.token_hash = ? AND p.used_at IS NULL AND p.expires_at > NOW() LIMIT 1"+store.ForUpdate(),
		hashHex,
	).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrResetTokenInvalid
	}
	if err != nil {
		return 0, err
	}
	// Retire this link and every sibling: one left valid could replace the
	// password again after this reset.
	if err := InvalidateResetTokensTx(ctx, tx, userID); err != nil {
		return 0, err
	}
	return userID, nil
}

// LockEmailTx serializes address edits with reset link issuance.
func LockEmailTx(ctx context.Context, tx *sql.Tx, userID int64) (string, error) {
	var email string
	//nolint:gosec // ForUpdate adds only the dialect's fixed locking clause.
	err := tx.QueryRowContext(ctx, "SELECT email FROM users WHERE id = ?"+store.ForUpdate(), userID).Scan(&email)
	return email, err
}

// ChangeEmailEpochTx retires both reset and signup links sent to the previous address.
func ChangeEmailEpochTx(ctx context.Context, tx *sql.Tx, userID int64) (int64, error) {
	if _, err := tx.ExecContext(ctx, "UPDATE users SET email_verified = 0 WHERE id = ?", userID); err != nil {
		return 0, err
	}
	if err := InvalidateResetTokensTx(ctx, tx, userID); err != nil {
		return 0, err
	}
	return BumpEpochTx(ctx, tx, userID)
}

// InvalidateResetTokensTx retires reset and signup links for userID. Call it
// in the transaction that replaces the account's password.
func InvalidateResetTokensTx(ctx context.Context, tx *sql.Tx, userID int64) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM email_verifications WHERE user_id = ?", userID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE password_resets SET used_at = NOW() WHERE user_id = ? AND used_at IS NULL", userID)
	return err
}
