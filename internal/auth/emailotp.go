package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// Email OTP shares SMS OTP code generation + hashing primitives — only the
// transport differs. Redis ticket TTL mirrors SMS for UX consistency.
const EmailOTPTTLSeconds = 600 // 10 min (email delivery latency tolerant)

// GenerateEmailOTP returns a zero-padded 6-digit code (reuses SMS impl).
func GenerateEmailOTP() (string, error) { return GenerateSMSOTP() }

// EmailOTPHash reuses the SMS OTP SHA-256 hash.
func EmailOTPHash(code string) string { return SMSOTPHash(code) }

// StoreEmailOTP stashes a SHA-256 hash in Redis; returns an opaque ticket.
func StoreEmailOTP(ctx context.Context, rdb *redis.Client, userID, epoch int64, code string) (string, error) {
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	ticket := base64.RawURLEncoding.EncodeToString(raw)
	key := fmt.Sprintf("hpg:%s:%s", emailOTPKind(userID, epoch), ticket)
	val := fmt.Sprintf("%d:%s", userID, EmailOTPHash(code))
	return ticket, rdb.Set(ctx, key, val, EmailOTPTTLSeconds*time.Second).Err()
}

// The namespace includes the account and the epoch read with its recipient.
// Tickets issued before this binding was added are deliberately not read.
func emailOTPKind(userID, epoch int64) string {
	return fmt.Sprintf("emailotp2:%d:%d", userID, epoch)
}

// VerifyEmailOTP consumes a valid code only in the expected account and epoch.
func VerifyEmailOTP(ctx context.Context, rdb *redis.Client, userID, epoch int64, ticket, code string) (int64, error) {
	return verifyOTP(ctx, rdb, emailOTPKind(userID, epoch), ticket, code)
}
