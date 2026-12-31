package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// API key format: hpg_<8charprefix>_<32bytebase64>
//
// Verification path is on every authenticated REST request, so it must be
// cheap. We use HMAC-SHA256 keyed with APP_SECRET (the same value HKDF-fed
// into installstate.Manager); ~microseconds per verify vs ~150 ms for
// Argon2id. Bearer tokens already carry ≥192 bits of entropy, so HMAC's
// preimage resistance is the only property we need.
//
// Legacy rows that have only the Argon2id hash (`key_hash`) still verify via
// the slow path and are auto-rehashed to `key_hmac` on first use.

var ErrAPIKeyInvalid = errors.New("api key invalid")

// HMACKey is the runtime key used by HMAC-SHA256 verification. Set by
// main.go from APP_SECRET. Empty disables HMAC fast-path (legacy Argon2id
// only).
var HMACKey []byte

// SetHMACKey wires the verification key. Safe to call once at startup.
func SetHMACKey(k []byte) { HMACKey = k }

func hmacHex(secret string) string {
	if len(HMACKey) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, HMACKey)
	mac.Write([]byte(secret))
	return hex.EncodeToString(mac.Sum(nil))
}

// CreateAPIKey issues a new key for userID with the supplied name + scopes.
// Returns the plaintext key (shown ONCE to the user) and DB id.
func CreateAPIKey(ctx context.Context, db *sql.DB, userID int64, name, scopes string) (plain string, id int64, prefix string, err error) {
	return createAPIKey(ctx, db, name, scopes, "id = ?", []any{userID})
}

// CreateAPIKey binds the new key to the login that requested it.
func (s *Session) CreateAPIKey(ctx context.Context, db *sql.DB, name, scopes string) (string, int64, string, error) {
	where, args := sessionCondition(s.UserID, s.Epoch, s.Binding)
	return createAPIKey(ctx, db, name, scopes, where, args)
}

func createAPIKey(ctx context.Context, db *sql.DB, name, scopes, where string, args []any) (plain string, id int64, prefix string, err error) {
	prefixBytes := make([]byte, 6)
	if _, err := rand.Read(prefixBytes); err != nil {
		return "", 0, "", err
	}
	prefix = base64.RawURLEncoding.EncodeToString(prefixBytes)[:8]

	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return "", 0, "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	plain = fmt.Sprintf("hpg_%s_%s", prefix, secret)

	// Argon2id for back-compat (legacy verify path).
	hash, err := HashPassword(secret)
	if err != nil {
		return "", 0, "", err
	}
	mac := hmacHex(secret)

	// Retry on UNIQUE-prefix collision (migration 00008 added the constraint).
	// 48-bit prefix means collisions are vanishingly rare in practice, but
	// the loop makes correctness obvious to a reader.
	var res sql.Result
	for attempt := 0; attempt < 5; attempt++ {
		// Stamp the owner's current epoch in the same statement: a privilege
		// change racing the insert must not mint a key that outlives it.
		//nolint:gosec // Both callers supply fixed predicates and bind all values separately.
		res, err = db.ExecContext(ctx, `INSERT INTO api_keys (user_id, name, key_prefix, key_hash, key_hmac, scopes, auth_epoch)
			 SELECT id, ?, ?, ?, ?, ?, auth_epoch FROM users WHERE `+where,
			append([]any{name, prefix, hash, nullableStr(mac), scopes}, args...)...)
		if err == nil {
			n, err := res.RowsAffected()
			if err != nil {
				return "", 0, "", err
			}
			if n != 1 {
				return "", 0, "", ErrUserGone
			}
			break
		}
		if !strings.Contains(err.Error(), "Duplicate") {
			return "", 0, "", err
		}
		// Regenerate prefix + plain on collision.
		_, _ = rand.Read(prefixBytes)
		prefix = base64.RawURLEncoding.EncodeToString(prefixBytes)[:8]
		plain = fmt.Sprintf("hpg_%s_%s", prefix, secret)
	}
	if err != nil {
		return "", 0, "", err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return "", 0, "", err
	}
	return plain, id, prefix, nil
}

// VerifyAPIKey parses, looks up, and verifies a bearer token.
// clientIP is recorded in last_used_ip; pass "" to leave it unchanged. A key
// with an address allowlist is denied (ErrAPIKeyIPDenied) unless clientIP is on it.
// On success returns the owning user id, role, and the key's comma-separated
// scopes. An empty string grants nothing (see middleware.APICaller.HasScope).
func VerifyAPIKey(ctx context.Context, db *sql.DB, token, clientIP string) (userID, keyID int64, role, scopes string, err error) {
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, "hpg_") {
		return 0, 0, "", "", ErrAPIKeyInvalid
	}
	// Parse positionally: "hpg_" + 8-char prefix + "_" + secret. Splitting on
	// "_" instead was wrong, because the prefix is base64url and roughly one
	// key in eight contains a "_" - those keys parsed into a short prefix and
	// were rejected forever, at issue time, with no way to tell them from a
	// bad token. The rate-limit middleware already reads token[4:12].
	rest := strings.TrimPrefix(token, "hpg_")
	if len(rest) < 10 || rest[8] != '_' {
		return 0, 0, "", "", ErrAPIKeyInvalid
	}
	prefix, secret := rest[:8], rest[9:]
	if secret == "" {
		return 0, 0, "", "", ErrAPIKeyInvalid
	}

	var (
		id, uid   int64
		hash      string
		hmacCol   sql.NullString
		scopeCol  sql.NullString
		revoked   sql.NullTime
		expires   sql.NullTime
		keyEpoch  int64
		userEpoch int64
		active    bool
		allowed   string
	)
	// One joined read carries the owner's live state too: role, activation and
	// authorization epoch, so no request pays a second round trip. The INNER
	// JOIN also makes a deleted owner a no-rows denial.
	err = db.QueryRowContext(ctx,
		`SELECT k.id, k.user_id, k.key_hash, k.key_hmac, k.scopes, k.revoked_at, k.expires_at, k.auth_epoch, k.allowed_cidrs,
		        u.role, u.is_active, u.auth_epoch
		   FROM api_keys k JOIN users u ON u.id = k.user_id
		  WHERE k.key_prefix = ? LIMIT 1`,
		prefix,
	).Scan(&id, &uid, &hash, &hmacCol, &scopeCol, &revoked, &expires, &keyEpoch, &allowed, &role, &active, &userEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, "", "", ErrAPIKeyInvalid
	}
	if err != nil {
		// Indeterminate, never permissive: the caller denies on any error.
		return 0, 0, "", "", err
	}
	if revoked.Valid {
		return 0, 0, "", "", ErrAPIKeyInvalid
	}
	if expires.Valid && time.Now().UTC().After(expires.Time) {
		return 0, 0, "", "", ErrAPIKeyInvalid
	}
	// The key is a snapshot of the owner's privileges at issue time; any epoch
	// bump (role, scope, activation, reseller, password, delete) retires it.
	if !active || keyEpoch != userEpoch {
		return 0, 0, "", "", ErrAPIKeyInvalid
	}
	// Before any secret check: a wrong address must not cost KDF work or touch
	// the usage columns.
	if !apiKeyIPAllowed(allowed, clientIP) {
		return 0, 0, "", "", ErrAPIKeyIPDenied
	}
	scopes = scopeCol.String

	// Fast path: constant-time HMAC compare. A usable stored HMAC is
	// AUTHORITATIVE - a mismatch denies here. Falling through to Argon2 on
	// every miss let anyone who knew a prefix force 64 MiB of uncancellable
	// KDF work per request. Rotating APP_SECRET revokes every key
	// (cmd/rotate-secret), so no rotated row reaches either path.
	if want, ok := storedHMAC(hmacCol); ok {
		got, gerr := hex.DecodeString(hmacHex(secret))
		if gerr == nil && subtle.ConstantTimeCompare(want, got) == 1 {
			finalizeAPIKey(ctx, db, id, uid, secret, hmacCol.String, clientIP)
			return uid, id, role, scopes, nil
		}
		return 0, 0, "", "", ErrAPIKeyInvalid
	}

	// Legacy compat path: no usable HMAC on the row (key predates HMAC, or
	// the column is corrupt). Argon2id from key_hash, under its own
	// budget; on success write key_hmac so the next call takes the fast path.
	release, berr := legacyKDF.acquire(ctx, prefix)
	if berr != nil {
		return 0, 0, "", "", berr
	}
	defer release()
	if err := VerifyPassword(hash, secret); err != nil {
		return 0, 0, "", "", ErrAPIKeyInvalid
	}
	finalizeAPIKey(ctx, db, id, uid, secret, "", clientIP)
	return uid, id, role, scopes, nil
}

// storedHMAC decodes key_hmac when it can decide a verification. A NULL, empty
// or undecodable value is "no HMAC on this row", which routes to the compat
// path - a corrupted column must not brick a key permanently.
func storedHMAC(col sql.NullString) ([]byte, bool) {
	if !col.Valid || col.String == "" || len(HMACKey) == 0 {
		return nil, false
	}
	b, err := hex.DecodeString(col.String)
	if err != nil || len(b) != sha256.Size {
		return nil, false
	}
	return b, true
}

func finalizeAPIKey(ctx context.Context, db *sql.DB, id, uid int64, secret, existingHMAC, clientIP string) {
	if clientIP != "" {
		_, _ = db.ExecContext(ctx,
			"UPDATE api_keys SET last_used_at=NOW(), last_used_ip=?, use_count=use_count+1 WHERE id=?", clientIP, id)
	} else {
		_, _ = db.ExecContext(ctx, "UPDATE api_keys SET last_used_at=NOW(), use_count=use_count+1 WHERE id=?", id)
	}
	if len(HMACKey) == 0 {
		return
	}
	mac := hmacHex(secret)
	if mac == existingHMAC {
		return
	}
	_, _ = db.ExecContext(ctx, "UPDATE api_keys SET key_hmac = ? WHERE id = ?", mac, id)
}

func nullableStr(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}
