package handlers

import (
	"context"
	"database/sql"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

// A key whose chosen expiry did not persist must not survive to be shown.
func TestApplyAPIKeyLimits(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	auth.SetHMACKey([]byte("test-key-do-not-use"))
	t.Cleanup(func() { auth.SetHMACKey(nil) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "keys.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx := context.Background()
	if _, err := db.Exec(`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'c@example.test', '', 'client')`); err != nil {
		t.Fatal(err)
	}

	tok, id, _, err := auth.CreateAPIKey(ctx, db, 1, "ok", "client:read")
	if err != nil {
		t.Fatal(err)
	}
	if err := applyAPIKeyLimits(ctx, db, id, 30, 60, ""); err != nil {
		t.Fatalf("apply: %v", err)
	}
	var rpm sql.NullInt64
	var exp sql.NullTime
	if err := db.QueryRow("SELECT rate_limit_rpm, expires_at FROM api_keys WHERE id = ?", id).Scan(&rpm, &exp); err != nil {
		t.Fatal(err)
	}
	if rpm.Int64 != 60 || !exp.Valid {
		t.Fatalf("limits not stored: rpm=%v expires=%v", rpm, exp)
	}
	if _, _, _, _, err := auth.VerifyAPIKey(ctx, db, tok, ""); err != nil {
		t.Fatalf("key with a future expiry denied: %v", err)
	}

	_, id, _, err = auth.CreateAPIKey(ctx, db, 1, "broken", "client:read")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER no_expiry BEFORE UPDATE OF expires_at ON api_keys
		BEGIN SELECT RAISE(ABORT, 'expiry write failed'); END`); err != nil {
		t.Fatal(err)
	}
	if err := applyAPIKeyLimits(ctx, db, id, 30, 0, ""); err == nil {
		t.Fatal("failed expiry write reported success")
	}
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM api_keys WHERE id = ?", id).Scan(&n)
	if n != 0 {
		t.Fatal("key without its expiry was kept")
	}
}
