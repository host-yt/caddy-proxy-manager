package auth

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// Minimal schema: only the columns VerifyAPIKey touches. A real MySQL is not
// needed to prove the epoch/activation gate.
const apiKeyTestSchema = `
CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  role TEXT NOT NULL DEFAULT 'client',
  is_active INTEGER NOT NULL DEFAULT 1,
  auth_epoch INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL UNIQUE,
  key_hash TEXT NOT NULL,
  key_hmac TEXT,
  scopes TEXT NOT NULL DEFAULT '',
  last_used_at TIMESTAMP NULL,
  last_used_ip TEXT NOT NULL DEFAULT '',
  use_count INTEGER NOT NULL DEFAULT 0,
  revoked_at TIMESTAMP NULL,
  expires_at TIMESTAMP NULL,
  auth_epoch INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMP NULL
);
`

func newAPIKeyTestDB(t *testing.T) *sql.DB {
	t.Helper()
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	// SQLite is single-writer: one connection, as internal/store does, so a
	// pooled second conn can never turn a verify into SQLITE_BUSY.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(apiKeyTestSchema); err != nil {
		t.Fatalf("schema: %v", err)
	}
	return db
}

// newTestKey seeds a user at the given epoch and issues a key for it.
func newTestKey(t *testing.T, db *sql.DB, role string, epoch int64) (token string, userID int64) {
	t.Helper()
	ctx := context.Background()
	res, err := db.ExecContext(ctx, "INSERT INTO users (role, is_active, auth_epoch) VALUES (?, 1, ?)", role, epoch)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	userID, _ = res.LastInsertId()
	token, _, _, err = CreateAPIKey(ctx, db, userID, "test", "admin:read", 0)
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	return token, userID
}

func TestVerifyAPIKeyHealthyKeyWorks(t *testing.T) {
	defer SetHMACKey(nil)
	SetHMACKey([]byte("test-key-do-not-use"))
	db := newAPIKeyTestDB(t)
	token, userID := newTestKey(t, db, "admin", 7)

	uid, _, role, scopes, err := VerifyAPIKey(context.Background(), db, token, "")
	if err != nil {
		t.Fatalf("healthy key denied: %v", err)
	}
	if uid != userID || role != "admin" || scopes != "admin:read" {
		t.Fatalf("unexpected principal: uid=%d role=%q scopes=%q", uid, role, scopes)
	}
}

func TestVerifyAPIKeyDeniedWhenUserDeactivated(t *testing.T) {
	defer SetHMACKey(nil)
	SetHMACKey([]byte("test-key-do-not-use"))
	db := newAPIKeyTestDB(t)
	token, userID := newTestKey(t, db, "admin", 0)

	if _, err := db.Exec("UPDATE users SET is_active = 0 WHERE id = ?", userID); err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	if _, _, _, _, err := VerifyAPIKey(context.Background(), db, token, ""); !errors.Is(err, ErrAPIKeyInvalid) {
		t.Fatalf("deactivated owner: want ErrAPIKeyInvalid, got %v", err)
	}
}

func TestVerifyAPIKeyDeniedAfterEpochBump(t *testing.T) {
	defer SetHMACKey(nil)
	SetHMACKey([]byte("test-key-do-not-use"))
	db := newAPIKeyTestDB(t)
	token, userID := newTestKey(t, db, "admin", 3)

	if _, _, _, _, err := VerifyAPIKey(context.Background(), db, token, ""); err != nil {
		t.Fatalf("key should work before the bump: %v", err)
	}
	// What a role change / reseller suspend does inside its transaction.
	if _, err := db.Exec("UPDATE users SET role = 'client', auth_epoch = auth_epoch + 1 WHERE id = ?", userID); err != nil {
		t.Fatalf("bump: %v", err)
	}
	if _, _, _, _, err := VerifyAPIKey(context.Background(), db, token, ""); !errors.Is(err, ErrAPIKeyInvalid) {
		t.Fatalf("after epoch bump: want ErrAPIKeyInvalid, got %v", err)
	}
}

func TestVerifyAPIKeyDeniedWhenUserDeleted(t *testing.T) {
	defer SetHMACKey(nil)
	SetHMACKey([]byte("test-key-do-not-use"))
	db := newAPIKeyTestDB(t)
	token, userID := newTestKey(t, db, "admin", 0)

	if _, err := db.Exec("DELETE FROM users WHERE id = ?", userID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	if _, _, _, _, err := VerifyAPIKey(context.Background(), db, token, ""); !errors.Is(err, ErrAPIKeyInvalid) {
		t.Fatalf("deleted owner: want ErrAPIKeyInvalid, got %v", err)
	}
}

// An unreadable database must surface as an error (the caller denies), never as
// a silent pass.
func TestVerifyAPIKeyDBErrorDenies(t *testing.T) {
	defer SetHMACKey(nil)
	SetHMACKey([]byte("test-key-do-not-use"))
	db := newAPIKeyTestDB(t)
	token, _ := newTestKey(t, db, "admin", 0)

	db.Close()
	uid, _, role, _, err := VerifyAPIKey(context.Background(), db, token, "")
	if err == nil {
		t.Fatal("closed db: want error, got nil")
	}
	if uid != 0 || role != "" {
		t.Fatalf("closed db leaked a principal: uid=%d role=%q", uid, role)
	}
}

// A key issued while the owner's epoch was already non-zero must carry that
// epoch, not 0.
func TestCreateAPIKeyStampsCurrentEpoch(t *testing.T) {
	defer SetHMACKey(nil)
	SetHMACKey([]byte("test-key-do-not-use"))
	db := newAPIKeyTestDB(t)
	_, userID := newTestKey(t, db, "admin", 9)

	var stamped int64
	if err := db.QueryRow("SELECT auth_epoch FROM api_keys WHERE user_id = ?", userID).Scan(&stamped); err != nil {
		t.Fatalf("read stamp: %v", err)
	}
	if stamped != 9 {
		t.Fatalf("stamped epoch = %d, want 9", stamped)
	}
}

// TestVerifyAPIKeyPrefixContainingUnderscore is the regression for the token
// parser: the 8-char prefix is base64url, so about one key in eight contains a
// "_". Splitting the token on "_" cut those keys short and rejected them at
// issue time - a key that could never work, indistinguishable from a bad token.
func TestVerifyAPIKeyPrefixContainingUnderscore(t *testing.T) {
	defer SetHMACKey(nil)
	SetHMACKey([]byte("test-key-do-not-use"))
	db := newAPIKeyTestDB(t)

	ctx := context.Background()
	res, err := db.ExecContext(ctx, "INSERT INTO users (role, is_active, auth_epoch) VALUES ('admin', 1, 0)")
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	userID, _ := res.LastInsertId()

	// Issue keys until one lands with an underscore in its prefix, so the test
	// exercises a real key produced by CreateAPIKey.
	var token string
	for i := 0; i < 200; i++ {
		tok, _, prefix, err := CreateAPIKey(ctx, db, userID, "test", "admin:read", 0)
		if err != nil {
			t.Fatalf("create key: %v", err)
		}
		if strings.Contains(prefix, "_") {
			token = tok
			break
		}
	}
	if token == "" {
		t.Skip("no underscore prefix generated in 200 tries")
	}
	if _, _, role, _, err := VerifyAPIKey(ctx, db, token, ""); err != nil {
		t.Fatalf("key with an underscore in its prefix denied: %v", err)
	} else if role != "admin" {
		t.Fatalf("role = %q, want admin", role)
	}
}

// Malformed tokens stay rejected after the positional parse.
func TestVerifyAPIKeyRejectsMalformed(t *testing.T) {
	defer SetHMACKey(nil)
	SetHMACKey([]byte("test-key-do-not-use"))
	db := newAPIKeyTestDB(t)
	for _, tok := range []string{"", "hpg_", "hpg_short_", "hpg_abcdefgh", "hpg_abcdefghXsecret", "nope_abcdefgh_secret"} {
		if _, _, _, _, err := VerifyAPIKey(context.Background(), db, tok, ""); !errors.Is(err, ErrAPIKeyInvalid) {
			t.Errorf("VerifyAPIKey(%q) = %v, want ErrAPIKeyInvalid", tok, err)
		}
	}
}

func TestCreateAPIKeyPersistsRequestedExpiry(t *testing.T) {
	defer SetHMACKey(nil)
	SetHMACKey([]byte("test-key-do-not-use"))
	db := newAPIKeyTestDB(t)
	ctx := context.Background()
	permanent, userID := newTestKey(t, db, "client", 0)

	var permanentExpiry sql.NullTime
	if err := db.QueryRow("SELECT expires_at FROM api_keys WHERE user_id = ?", userID).Scan(&permanentExpiry); err != nil || permanentExpiry.Valid {
		t.Fatalf("zero-day expiry = %v, err = %v; want NULL", permanentExpiry, err)
	}
	if _, _, _, _, err := VerifyAPIKey(ctx, db, permanent, ""); err != nil {
		t.Fatalf("permanent key denied: %v", err)
	}

	const days = 3650
	before := time.Now().UTC().Truncate(time.Second).AddDate(0, 0, days)
	token, id, _, err := CreateAPIKey(ctx, db, userID, "finite", "client:read", days)
	if err != nil {
		t.Fatalf("create finite key: %v", err)
	}
	var expiry sql.NullTime
	if err := db.QueryRow("SELECT expires_at FROM api_keys WHERE id = ?", id).Scan(&expiry); err != nil {
		t.Fatalf("read expiry: %v", err)
	}
	if !expiry.Valid || expiry.Time.Before(before) || expiry.Time.After(time.Now().UTC().AddDate(0, 0, days)) {
		t.Fatalf("expiry = %v; want %d days from creation", expiry, days)
	}
	if _, _, _, _, err := VerifyAPIKey(ctx, db, token, ""); err != nil {
		t.Fatalf("key denied before expiry: %v", err)
	}
	if _, err := db.Exec("UPDATE api_keys SET expires_at = datetime('now', '-1 day') WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := VerifyAPIKey(ctx, db, token, ""); !errors.Is(err, ErrAPIKeyInvalid) {
		t.Fatalf("expired key: want ErrAPIKeyInvalid, got %v", err)
	}
}

func TestCreateAPIKeyExpiryWriteFailureLeavesNoKey(t *testing.T) {
	db := newAPIKeyTestDB(t)
	if _, err := db.Exec(`
		INSERT INTO users (id) VALUES (1);
		CREATE TRIGGER reject_expiry BEFORE INSERT ON api_keys
		WHEN NEW.expires_at IS NOT NULL
		BEGIN SELECT RAISE(ABORT, 'cannot save expiry'); END;
		CREATE TRIGGER reject_expiry_update BEFORE UPDATE OF expires_at ON api_keys
		BEGIN SELECT RAISE(ABORT, 'cannot save expiry'); END;
	`); err != nil {
		t.Fatal(err)
	}

	token, id, prefix, err := CreateAPIKey(context.Background(), db, 1, "finite", "client:read", 30)
	if err == nil || token != "" || id != 0 || prefix != "" {
		t.Fatal("expiry write failure must return an error and no key")
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM api_keys").Scan(&count); err != nil || count != 0 {
		t.Fatalf("key count = %d, err = %v; want zero persisted keys", count, err)
	}
}
