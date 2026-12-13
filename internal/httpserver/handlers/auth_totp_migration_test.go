package handlers

import (
	"database/sql"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func TestUpgradeTOTPSecret(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "totp.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		testUpgradeTOTPSecret(t, db)
	})
	t.Run("MariaDB", func(t *testing.T) {
		db := openTestDBHandlers(t)
		defer db.Close()
		testUpgradeTOTPSecret(t, db)
	})
}

func testUpgradeTOTPSecret(t *testing.T, db *sql.DB) {
	t.Helper()
	st, err := installstate.New(t.TempDir(), "test-only-install-state-encryption-key")
	if err != nil {
		t.Fatal(err)
	}
	const legacy = "JBSWY3DPEHPK3PXP"
	newEnc, err := st.Encrypt("KRUGS4ZANFZSAYJA")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		initialEnc any
		nextPlain  any
		nextEnc    any
		migrate    bool
	}{
		{name: "unchanged legacy", nextPlain: legacy, migrate: true},
		{name: "unchanged fallback", initialEnc: "Invalid", nextPlain: legacy, nextEnc: "Invalid", migrate: true},
		{name: "encrypted enrollment", nextEnc: newEnc},
		{name: "plaintext enrollment", nextPlain: "KRUGS4ZANFZSAYJA"},
		{name: "cleared secret"},
		{name: "null changed to empty", nextPlain: legacy, nextEnc: ""},
		{name: "ciphertext changed only in case", initialEnc: "Invalid", nextPlain: legacy, nextEnc: "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			id, _, cleanup := insertEpochTestUser(t, db, "admin")
			defer cleanup()
			set := func(plain, enc any) {
				t.Helper()
				if _, err := db.ExecContext(ctx, "UPDATE users SET totp_secret = ?, totp_secret_enc = ? WHERE id = ?", plain, enc, id); err != nil {
					t.Fatal(err)
				}
			}
			set(legacy, tc.initialEnc)
			secret, ok, previousEnc := readTOTPSecret(ctx, db, st, id)
			if !ok || secret != legacy || previousEnc == nil {
				t.Fatal("expected a legacy secret eligible for migration")
			}

			// Place the concurrent write after the read and before the upgrade.
			if !tc.migrate {
				set(tc.nextPlain, tc.nextEnc)
			}
			upgradeTOTPSecret(ctx, db, st, id, secret, *previousEnc)

			var plain, enc sql.NullString
			if err := db.QueryRowContext(ctx, "SELECT totp_secret, totp_secret_enc FROM users WHERE id = ?", id).Scan(&plain, &enc); err != nil {
				t.Fatal(err)
			}
			if tc.migrate {
				decrypted, err := st.Decrypt(enc.String)
				if err != nil || plain.Valid || !enc.Valid || decrypted != legacy {
					t.Fatal("expected the legacy secret to be moved into encrypted storage")
				}
			} else {
				wantPlain, hasPlain := tc.nextPlain.(string)
				wantEnc, hasEnc := tc.nextEnc.(string)
				if plain != (sql.NullString{String: wantPlain, Valid: hasPlain}) ||
					enc != (sql.NullString{String: wantEnc, Valid: hasEnc}) {
					t.Fatal("stale migration changed the newer secret state")
				}
			}
		})
	}
}
