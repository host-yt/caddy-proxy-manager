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

// CreateResetToken issues a one-time reset token for userID. Returns the
// plaintext token (only shown in the email) and stores its sha256 hash.
func CreateResetToken(ctx context.Context, db *sql.DB, userID int64, ip string) (string, error) {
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
	// 'expires_at > NOW()' check in LookupResetProof. A Go-side UTC timestamp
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

// ResetProof is a candidate reset proof. It only authorizes a password
// replacement after ConsumeTx succeeds in the replacement transaction.
type ResetProof struct {
	userID int64
	hash   string
}

// LookupResetProof finds the account before opening the write transaction, so
// locking that account does not depend on an earlier transaction snapshot.
func LookupResetProof(ctx context.Context, db *sql.DB, plain string) (ResetProof, error) {
	sum := sha256.Sum256([]byte(plain))
	proof := ResetProof{hash: hex.EncodeToString(sum[:])}
	err := db.QueryRowContext(ctx,
		`SELECT user_id FROM password_resets
		 WHERE token_hash = ? AND used_at IS NULL AND expires_at > NOW() LIMIT 1`,
		proof.hash,
	).Scan(&proof.userID)
	if errors.Is(err, sql.ErrNoRows) {
		return ResetProof{}, ErrResetTokenInvalid
	}
	return proof, err
}

// ConsumeTx verifies the proof and retires every outstanding reset link for
// the account. The caller must replace the password in the same transaction.
func (p ResetProof) ConsumeTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	// Lock the account before touching any token rows, matching the admin
	// password update's lock order. A competing replacement may have committed
	// since the lookup, so recheck the token with a guarded write under the lock.
	var lockedID int64
	err := tx.QueryRowContext(ctx, "SELECT id FROM users WHERE id = ?"+store.ForUpdate(), p.userID).Scan(&lockedID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrResetTokenInvalid
	}
	if err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE password_resets SET used_at = NOW()
		 WHERE user_id = ? AND token_hash = ? AND used_at IS NULL AND expires_at > NOW()`, p.userID, p.hash)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, ErrResetTokenInvalid
	}
	if err := InvalidateResetTokensTx(ctx, tx, p.userID); err != nil {
		return 0, err
	}
	return p.userID, nil
}

// InvalidateResetTokensTx retires unused reset tokens for a locked user row.
// Call it in the transaction that replaces the password.
func InvalidateResetTokensTx(ctx context.Context, tx *sql.Tx, userID int64) error {
	_, err := tx.ExecContext(ctx, "UPDATE password_resets SET used_at = NOW() WHERE user_id = ? AND used_at IS NULL", userID)
	return err
}
