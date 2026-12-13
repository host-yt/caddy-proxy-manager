package auth

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

// Completing one reset must retire every other outstanding link for the
// account, or an older link could replace the new password again.
func TestConsumeResetTokenRetiresSiblingLinks(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "reset.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	uid, _ := insertResetTestUser(t, db)
	other, _ := insertResetTestUser(t, db)

	older, err := CreateResetToken(ctx, db, uid, "")
	if err != nil {
		t.Fatal(err)
	}
	newer, err := CreateResetToken(ctx, db, uid, "")
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := CreateResetToken(ctx, db, other, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ConsumeResetToken(ctx, db, newer); err != nil || got != uid {
		t.Fatalf("consume newer: uid=%d err=%v", got, err)
	}
	if _, err := ConsumeResetToken(ctx, db, older); !errors.Is(err, ErrResetTokenInvalid) {
		t.Fatalf("older link after reset: err=%v, want ErrResetTokenInvalid", err)
	}
	if got, err := ConsumeResetToken(ctx, db, foreign); err != nil || got != other {
		t.Fatalf("another account's link was retired: uid=%d err=%v", got, err)
	}
}
