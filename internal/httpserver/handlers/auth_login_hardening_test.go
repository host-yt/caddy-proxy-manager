package handlers

import (
	"context"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
)

// authenticator enrolled after the secret was read.
func TestUpgradeTOTPSecretKeepsNewerEnrollment(t *testing.T) {
	db := openTestDBHandlers(t)
	ctx := context.Background()
	st, err := installstate.New(t.TempDir(), strings.Repeat("t", 32))
	if err != nil {
		t.Fatal(err)
	}
	id, _, cleanup := insertEpochTestUser(t, db, "admin")
	defer cleanup()
	if _, err := db.ExecContext(ctx,
		"UPDATE users SET totp_secret = 'OLDSECRETOLDSECRET', totp_secret_enc = NULL, totp_enabled = 1 WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}

	old, ok, needsMigrate := readTOTPSecret(ctx, db, st, id)
	if !ok || !needsMigrate || old != "OLDSECRETOLDSECRET" {
		t.Fatalf("legacy read: %q ok=%v migrate=%v", old, ok, needsMigrate)
	}
	// A concurrent re-enrollment commits before the migration write.
	if err := writeTOTPSecret(ctx, db, st, id, "NEWSECRETNEWSECRET"); err != nil {
		t.Fatal(err)
	}
	upgradeTOTPSecret(ctx, db, st, id, old)
	if got, _, _ := readTOTPSecret(ctx, db, st, id); got != "NEWSECRETNEWSECRET" {
		t.Fatalf("migration restored the replaced secret: got %q", got)
	}

	// The ordinary migration still happens.
	id2, _, cleanup2 := insertEpochTestUser(t, db, "admin")
	defer cleanup2()
	if _, err := db.ExecContext(ctx,
		"UPDATE users SET totp_secret = 'LEGACYLEGACYLEGAC', totp_enabled = 1 WHERE id = ?", id2); err != nil {
		t.Fatal(err)
	}
	upgradeTOTPSecret(ctx, db, st, id2, "LEGACYLEGACYLEGAC")
	if got, ok, migrate := readTOTPSecret(ctx, db, st, id2); !ok || migrate || got != "LEGACYLEGACYLEGAC" {
		t.Fatalf("migration: got %q ok=%v migrate=%v", got, ok, migrate)
	}
}
