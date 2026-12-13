package handlers

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

// A signup link followed after an admin suspended the pending account must
// confirm the email but leave the suspension in place.
func TestVerifyEmailKeepsSuspension(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "verify-email.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h := &AuthHandlers{DB: func() *sql.DB { return db }, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()

	for _, suspend := range []bool{false, true} {
		t.Run(fmt.Sprintf("suspended=%t", suspend), func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := tx.Exec(`INSERT INTO users (email, password_hash, role, is_active, email_verified)
				VALUES (?, 'x', 'client', 0, 0)`, fmt.Sprintf("signup-%t@example.com", suspend))
			if err != nil {
				t.Fatal(err)
			}
			uid, _ := res.LastInsertId()
			token, err := createEmailVerifyToken(ctx, tx, uid)
			if err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if suspend { // what the admin suspend action writes
				if _, err := db.Exec(`UPDATE users SET is_active = 0, auth_epoch = auth_epoch + 1 WHERE id = ?`, uid); err != nil {
					t.Fatal(err)
				}
			}
			h.VerifyEmail(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/auth/verify?token="+url.QueryEscape(token), nil))
			var active, verified bool
			if err := db.QueryRow(`SELECT is_active, email_verified FROM users WHERE id = ?`, uid).Scan(&active, &verified); err != nil {
				t.Fatal(err)
			}
			if !verified || active == suspend {
				t.Fatalf("active=%t verified=%t, want active=%t verified=true", active, verified, !suspend)
			}
		})
	}
}
