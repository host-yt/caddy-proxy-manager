package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const SMSOTPTTLSeconds = 300 // 5 min

// GenerateSMSOTP returns a zero-padded 6-digit code.
func GenerateSMSOTP() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// SMSOTPHash returns the hex-encoded SHA-256 of a code. Exported for handlers.
func SMSOTPHash(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}

// StoreSMSOTP stashes a SHA-256 hash of the code in Redis for 5 min.
// Returns an opaque ticket stored in a browser cookie.
func StoreSMSOTP(ctx context.Context, rdb *redis.Client, userID int64, code string) (string, error) {
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	ticket := base64.RawURLEncoding.EncodeToString(raw)
	key := fmt.Sprintf("hpg:smsotp:%s", ticket)
	val := otpValue(userID, SMSOTPHash(code))
	return ticket, rdb.Set(ctx, key, val, SMSOTPTTLSeconds*time.Second).Err()
}

// VerifySMSOTP verifies the code, deletes the ticket on success, returns userID.
func VerifySMSOTP(ctx context.Context, rdb *redis.Client, ticket, code string) (int64, error) {
	return verifyOTP(ctx, rdb, "smsotp", ticket, code)
}

// compareAndDel deletes KEYS[1] only if it still holds ARGV[1]; returns 1 for
// exactly one caller, so concurrent requests cannot both consume one code.
var compareAndDel = redis.NewScript(`if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("DEL", KEYS[1]) end return 0`)

// verifyOTP checks code against the hpg:<kind>:<ticket> entry and consumes it
// atomically; any Redis error fails closed.
func verifyOTP(ctx context.Context, rdb *redis.Client, kind, ticket, code string) (int64, error) {
	key := fmt.Sprintf("hpg:%s:%s", kind, ticket)
	stored, err := rdb.Get(ctx, key).Result()
	if err != nil {
		return 0, fmt.Errorf("%s: ticket not found or expired", kind)
	}
	userID, storedHash, issued, ok := parseOTPValue(stored)
	if !ok {
		return 0, fmt.Errorf("%s: bad store format", kind)
	}
	// A factor or email change since issue voids every code sent before it.
	// An unreadable marker fails closed.
	inv, err := rdb.Get(ctx, otpInvalidatedKey(userID)).Int64()
	if err != nil && !errors.Is(err, redis.Nil) {
		return 0, fmt.Errorf("%s: invalidation check failed", kind)
	}
	if err == nil && issued <= inv {
		return 0, fmt.Errorf("%s: code invalidated", kind)
	}
	if subtle.ConstantTimeCompare([]byte(SMSOTPHash(code)), []byte(storedHash)) != 1 {
		return 0, fmt.Errorf("%s: invalid code", kind)
	}
	if n, err := compareAndDel.Run(ctx, rdb, []string{key}, stored).Int(); err != nil || n != 1 {
		return 0, fmt.Errorf("%s: code already used", kind)
	}
	return userID, nil
}

// otpInvalidateTTL outlives the longest OTP ticket (email, 10 min).
const otpInvalidateTTL = 15 * time.Minute

func otpInvalidatedKey(userID int64) string { return fmt.Sprintf("hpg:otpinv:%d", userID) }

// otpValue is "userID:hash:issuedUnixNano".
func otpValue(userID int64, hash string) string {
	return fmt.Sprintf("%d:%s:%d", userID, hash, time.Now().UnixNano())
}

// parseOTPValue splits a stored value; a pre-timestamp "userID:hash" entry
// parses with issued 0, so any invalidation marker voids it.
func parseOTPValue(v string) (userID int64, hash string, issued int64, ok bool) {
	parts := strings.SplitN(v, ":", 3)
	if len(parts) < 2 {
		return 0, "", 0, false
	}
	userID, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return 0, "", 0, false
	}
	if len(parts) == 3 {
		issued, _ = strconv.ParseInt(parts[2], 10, 64)
	}
	return userID, parts[1], issued, true
}

// InvalidateUserOTPs voids every pending one-time code of a user: the DB
// enrollment codes are cleared and a marker rejects any login ticket issued
// before now. Call it when the user's email or a 2FA factor changes.
func (m *Manager) InvalidateUserOTPs(ctx context.Context, db *sql.DB, userID int64) {
	if m == nil || userID <= 0 {
		return
	}
	if db != nil {
		_, _ = db.ExecContext(ctx, `UPDATE users SET sms_otp_pending_hash = NULL, sms_otp_pending_exp = NULL,
			email_otp_pending_hash = NULL, email_otp_pending_exp = NULL WHERE id = ?`, userID)
	}
	if m.rdb != nil {
		_ = m.rdb.Set(ctx, otpInvalidatedKey(userID), strconv.FormatInt(time.Now().UnixNano(), 10), otpInvalidateTTL).Err()
	}
}
