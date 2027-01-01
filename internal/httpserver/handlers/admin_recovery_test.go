package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

const recoveryPassword = "correct horse battery"

func openRecoverySQLite(t *testing.T) (*sql.DB, string) {
	t.Helper()
	prev := store.Driver()
	path := sqlitetest.MigratedCopy(t, "recovery.db")
	db, err := store.Open(t.Context(), "sqlite3", installstate.BuildSQLiteDSN(path), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(); store.SetDriver(prev) })
	return db, path
}

// onBothDatabases runs fn on SQLite and, when TEST_DB_DSN is set, on MariaDB.
func onBothDatabases(t *testing.T, fn func(t *testing.T, db *sql.DB)) {
	t.Run("sqlite", func(t *testing.T) {
		db, _ := openRecoverySQLite(t)
		fn(t, db)
	})
	t.Run("mysql", func(t *testing.T) {
		db := openTestDBHandlers(t)
		prev := store.Driver()
		store.SetDriver("mysql")
		// Not defer: the seeded rows are deleted in cleanups, which run later.
		t.Cleanup(func() { _ = db.Close(); store.SetDriver(prev) })
		fn(t, db)
	})
}

func mustExec(t *testing.T, db *sql.DB, q string, args ...any) int64 {
	t.Helper()
	res, err := db.Exec(q, args...)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	id, _ := res.LastInsertId()
	return id
}

// seedRecoveryUser creates an account with every login method and factor.
func seedRecoveryUser(t *testing.T, db *sql.DB, role string, active bool) (int64, string) {
	t.Helper()
	tag := fmt.Sprintf("%s-%d", strings.ReplaceAll(role, "_", ""), time.Now().UnixNano())
	email := tag + "@example.test"
	exp := time.Now().UTC().Add(time.Hour).Format("2006-01-02 15:04:05")
	uid := mustExec(t, db, `INSERT INTO users (email, password_hash, password_set, role, full_name, is_active, is_restricted, email_verified,
		totp_secret, totp_secret_enc, totp_enabled, totp_pending_secret, totp_pending_exp, totp_pending_attempts,
		sms_otp_enabled, sms_otp_pending_hash, sms_otp_pending_exp,
		email_otp_enabled, email_otp_pending_hash, email_otp_pending_exp, has_passkey)
		VALUES (?, 'old', 0, ?, 'Name', ?, 1, 1, 's', 'e', 1, 'p', ?, 3, 1, 'h', ?, 1, 'h', ?, 1)`,
		email, role, active, exp, exp, exp)
	t.Cleanup(func() {
		del := func(q string, arg any) {
			if _, err := db.Exec(q, arg); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
		del("DELETE FROM audit_log WHERE entity = 'user' AND entity_id = ?", itoa64(uid))
		for _, table := range []string{"recovery_codes", "webauthn_credentials", "oauth_identities", "api_keys", "password_resets"} {
			del("DELETE FROM "+table+" WHERE user_id = ?", uid)
		}
		del("DELETE FROM users WHERE id = ?", uid)
	})
	mustExec(t, db, "INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, 'x')", uid)
	mustExec(t, db, "INSERT INTO webauthn_credentials (user_id, credential_id, public_key) VALUES (?, ?, 'k')", uid, tag)
	mustExec(t, db, "INSERT INTO oauth_identities (user_id, provider, subject) VALUES (?, 'github', ?)", uid, tag)
	mustExec(t, db, "INSERT INTO api_keys (user_id, name, key_prefix, key_hash) VALUES (?, 'k', ?, ?)", uid, tag[len(tag)-8:], tag)
	mustExec(t, db, "INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)", uid, tag, exp)
	return uid, email
}

// recoverySnapshot captures everything recovery may change for one account.
func recoverySnapshot(t *testing.T, db *sql.DB, uid int64) string {
	t.Helper()
	queries := []string{
		`SELECT CONCAT_WS('|', email, password_hash, password_set, role, is_active, is_restricted, email_verified, totp_enabled,
			totp_secret, totp_secret_enc, totp_pending_secret, totp_pending_attempts, totp_pending_exp IS NULL,
			sms_otp_enabled, sms_otp_pending_hash, sms_otp_pending_exp IS NULL,
			email_otp_enabled, email_otp_pending_hash, email_otp_pending_exp IS NULL,
			has_passkey, trust_generation, auth_epoch) FROM users WHERE id = ?`,
		"SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?",
		"SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?",
		"SELECT COUNT(*) FROM oauth_identities WHERE user_id = ?",
		"SELECT COUNT(*) FROM api_keys WHERE revoked_at IS NULL AND user_id = ?",
		"SELECT COUNT(*) FROM password_resets WHERE used_at IS NULL AND user_id = ?",
	}
	out := make([]string, 0, len(queries))
	for _, q := range queries {
		var v string
		if err := db.QueryRow(q, uid).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		out = append(out, v)
	}
	return strings.Join(out, " / ")
}

func TestRecoverAdminResetsEverything(t *testing.T) {
	onBothDatabases(t, func(t *testing.T, db *sql.DB) {
		for _, role := range []string{"admin", "super_admin"} {
			uid, email := seedRecoveryUser(t, db, role, true)
			for run := int64(1); run <= 2; run++ {
				res, err := RecoverAdmin(t.Context(), db, AdminRecovery{Email: " " + strings.ToUpper(email), Password: recoveryPassword})
				if err != nil {
					t.Fatalf("%s run %d: %v", role, run, err)
				}
				if wantKeys := 2 - run; res.RevokedKeys != wantKeys || res.Activated || res.Account.ID != uid {
					t.Fatalf("%s run %d: result %+v", role, run, res)
				}
				var hash string
				if err := db.QueryRow("SELECT password_hash FROM users WHERE id = ?", uid).Scan(&hash); err != nil {
					t.Fatal(err)
				}
				if err := auth.VerifyPassword(hash, recoveryPassword); err != nil {
					t.Fatalf("new password does not verify: %v", err)
				}
				// Scope flag is_restricted stays 1, everything else is reset.
				want := fmt.Sprintf("%s|%s|1|%s|1|1|0|0|0|1|0|1|0|1|0|%d|%d / 0 / 0 / 0 / 0 / 0", email, hash, role, run, run)
				if got := recoverySnapshot(t, db, uid); got != want {
					t.Fatalf("%s run %d:\n got %s\nwant %s", role, run, got, want)
				}
			}
			// Sessions carry the epoch they were minted with.
			if ok, err := auth.SessionValid(t.Context(), db, uid, 0, ""); err != nil || ok {
				t.Fatalf("old session still valid: %v %v", ok, err)
			}
			// Mandatory 2FA prompts for a passkey only when one is enrolled.
			if enrolled, err := hasLoginPasskey(t.Context(), db, uid); err != nil || enrolled {
				t.Fatalf("passkey still required: %v %v", enrolled, err)
			}
			var n int
			var actor, meta string
			var actorID sql.NullInt64
			if err := db.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'admin.recovery.cli' AND entity_id = ?", itoa64(uid)).Scan(&n); err != nil || n != 2 {
				t.Fatalf("audit rows = %d, %v", n, err)
			}
			if err := db.QueryRow("SELECT actor_type, user_id, meta FROM audit_log WHERE entity = 'user' AND entity_id = ? ORDER BY id LIMIT 1", itoa64(uid)).
				Scan(&actor, &actorID, &meta); err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(meta), &m); err != nil {
				t.Fatal(err)
			}
			if actor != "system" || actorID.Valid || m["email"] != email || m["activated"] != false || m["api_keys_revoked"] != float64(1) || len(m) != 3 {
				t.Fatalf("audit actor=%s user=%v meta=%s", actor, actorID, meta)
			}
		}
	})
}

func TestRecoverAdminRejectsClientAndUnknown(t *testing.T) {
	onBothDatabases(t, func(t *testing.T, db *sql.DB) {
		for _, role := range []string{"client", "support", "reseller", "api"} {
			uid, email := seedRecoveryUser(t, db, role, true)
			before := recoverySnapshot(t, db, uid)
			if _, err := RecoverAdmin(t.Context(), db, AdminRecovery{Email: email, Password: recoveryPassword}); !errors.Is(err, ErrRecoveryAccount) {
				t.Fatalf("%s: err = %v", role, err)
			}
			if after := recoverySnapshot(t, db, uid); after != before {
				t.Fatalf("%s changed: %s", role, after)
			}
		}
		uid, email := seedRecoveryUser(t, db, "admin", true)
		before := recoverySnapshot(t, db, uid)
		// The MySQL collation matches the accented spelling, login does not.
		for _, bad := range []string{"", "nobody@example.test", strings.Replace(email, "admin", "ädmin", 1), "%"} {
			if _, err := RecoverAdmin(t.Context(), db, AdminRecovery{Email: bad, Password: recoveryPassword}); !errors.Is(err, ErrRecoveryAccount) {
				t.Fatalf("%q: err = %v", bad, err)
			}
		}
		for password, want := range map[string]error{"elevenbytes": auth.ErrPasswordTooShort, "password1234": auth.ErrPasswordCommon} {
			if _, err := RecoverAdmin(t.Context(), db, AdminRecovery{Email: email, Password: password}); !errors.Is(err, want) {
				t.Fatalf("%s: %v", password, err)
			}
		}
		if after := recoverySnapshot(t, db, uid); after != before {
			t.Fatalf("admin changed: %s", after)
		}
	})
}

func TestRecoverAdminInactiveNeedsActivate(t *testing.T) {
	onBothDatabases(t, func(t *testing.T, db *sql.DB) {
		uid, email := seedRecoveryUser(t, db, "admin", false)
		before := recoverySnapshot(t, db, uid)
		if _, err := RecoverAdmin(t.Context(), db, AdminRecovery{Email: email, Password: recoveryPassword}); !errors.Is(err, ErrRecoveryInactive) {
			t.Fatalf("err = %v", err)
		}
		if after := recoverySnapshot(t, db, uid); after != before {
			t.Fatalf("refused recovery changed the account:\n%s\n%s", before, after)
		}
		res, err := RecoverAdmin(t.Context(), db, AdminRecovery{Email: email, Password: recoveryPassword, Activate: true})
		if err != nil || !res.Activated || res.Audit.Meta["activated"] != true {
			t.Fatalf("activate: %+v %v", res, err)
		}
		var active bool
		if err := db.QueryRow("SELECT is_active FROM users WHERE id = ?", uid).Scan(&active); err != nil || !active {
			t.Fatalf("active = %v, %v", active, err)
		}
	})
}

func TestRecoverAdminRollsBackWhenAuditFails(t *testing.T) {
	db, _ := openRecoverySQLite(t)
	uid, email := seedRecoveryUser(t, db, "super_admin", false)
	before := recoverySnapshot(t, db, uid)
	mustExec(t, db, "CREATE TRIGGER audit_down BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'audit down'); END")
	if _, err := RecoverAdmin(t.Context(), db, AdminRecovery{Email: email, Password: recoveryPassword, Activate: true}); err == nil || !strings.Contains(err.Error(), "audit down") {
		t.Fatalf("err = %v", err)
	}
	if after := recoverySnapshot(t, db, uid); after != before {
		t.Fatalf("not rolled back:\n%s\n%s", before, after)
	}
}

func TestRecoverAdminLeavesOtherUsers(t *testing.T) {
	onBothDatabases(t, func(t *testing.T, db *sql.DB) {
		_, email := seedRecoveryUser(t, db, "admin", true)
		others := map[int64]string{}
		for _, role := range []string{"admin", "super_admin", "client"} {
			uid, _ := seedRecoveryUser(t, db, role, true)
			others[uid] = recoverySnapshot(t, db, uid)
		}
		if _, err := RecoverAdmin(t.Context(), db, AdminRecovery{Email: email, Password: recoveryPassword}); err != nil {
			t.Fatal(err)
		}
		for uid, before := range others {
			if after := recoverySnapshot(t, db, uid); after != before {
				t.Fatalf("user %d changed:\n%s\n%s", uid, before, after)
			}
		}
	})
}

// The panel keeps writing while the command runs, from another process.
func TestRecoverAdminWaitsForPanelWrites(t *testing.T) {
	db, path := openRecoverySQLite(t)
	uid, email := seedRecoveryUser(t, db, "admin", true)
	panel, err := sql.Open("sqlite", installstate.BuildSQLiteDSN(filepath.Clean(path)))
	if err != nil {
		t.Fatal(err)
	}
	defer panel.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	stop, done := make(chan struct{}), make(chan error, 1)
	started := make(chan struct{})
	go func() {
		first := true
		for {
			tx, err := panel.BeginTx(ctx, nil)
			if err == nil {
				_, err = tx.ExecContext(ctx, "UPDATE users SET last_login_at = NOW() WHERE id = ?", uid)
				if first {
					close(started)
					first = false
				}
				time.Sleep(100 * time.Millisecond)
				if err == nil {
					err = tx.Commit()
				} else {
					_ = tx.Rollback()
				}
			}
			if err != nil {
				done <- err
				return
			}
			select {
			case <-stop:
				done <- nil
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	<-started
	for i := range 3 {
		if _, err := RecoverAdmin(ctx, db, AdminRecovery{Email: email, Password: recoveryPassword}); err != nil {
			t.Errorf("run %d: %v", i, err)
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatalf("panel write: %v", err)
	}
}
