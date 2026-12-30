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
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

// registerTestHandlers opens a migrated SQLite copy and auth handlers on it.
func registerTestHandlers(t *testing.T, name string) (*AuthHandlers, *sql.DB) {
	t.Helper()
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tpls, err := view.LoadAuthTemplates()
	if err != nil {
		t.Fatal(err)
	}
	return &AuthHandlers{DB: func() *sql.DB { return db }, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Templates: tpls}, db
}

// The sign-up form must answer a taken address exactly like a free one.
func TestRegisterSubmitHidesExistingAccounts(t *testing.T) {
	h, db := registerTestHandlers(t, "register.db")
	// The per-IP limiter is package-global; another test may have used these IPs.
	registerRateMu.Lock()
	delete(registerRateMap, "192.0.2.10")
	delete(registerRateMap, "192.0.2.11")
	registerRateMu.Unlock()
	for _, q := range []string{
		"INSERT INTO settings (`key`, value) VALUES ('auth.allow_self_registration', '1')",
		"INSERT INTO users (email, password_hash, role) VALUES ('taken@example.com', 'x', 'client')",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	submit := func(email, ip string) *httptest.ResponseRecorder {
		form := url.Values{"email": {email}, "password": {"long enough pw"}, "confirm_password": {"long enough pw"}}
		r := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = ip + ":1234"
		rec := httptest.NewRecorder()
		h.RegisterSubmit(rec, r)
		return rec
	}
	taken := submit("taken@example.com", "192.0.2.10")
	fresh := submit("fresh@example.com", "192.0.2.11")
	if taken.Code != fresh.Code || taken.Header().Get("Location") != fresh.Header().Get("Location") || taken.Body.String() != fresh.Body.String() {
		t.Fatalf("taken: %d %q, fresh: %d %q", taken.Code, taken.Header().Get("Location"), fresh.Code, fresh.Header().Get("Location"))
	}
	if fresh.Code != http.StatusSeeOther {
		t.Fatalf("fresh registration: status %d", fresh.Code)
	}
}

func TestRegisterSubmitDiscardsReusedUserTokens(t *testing.T) {
	h, db := registerTestHandlers(t, "register-reuse.db")
	registerRateMu.Lock()
	delete(registerRateMap, "192.0.2.212")
	registerRateMu.Unlock()
	for _, q := range []string{
		"INSERT INTO settings (`key`, value) VALUES ('auth.allow_self_registration', '1')",
		`INSERT INTO users (id, email, password_hash, role)
		 VALUES (1, 'keep@example.com', 'x', 'client'), (2, 'old@example.com', 'x', 'client')`,
		`INSERT INTO email_verifications (user_id, token_hash, expires_at)
		 VALUES (1, 'keep', '2099-01-01'), (2, 'old', '2099-01-01')`,
		`DELETE FROM users WHERE id = 2`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	form := url.Values{"email": {"new@example.com"}, "password": {"long enough pw"}, "confirm_password": {"long enough pw"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "192.0.2.212:1234"
	rec := httptest.NewRecorder()
	h.RegisterSubmit(rec, r)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("register: status %d", rec.Code)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE id = 2 AND email = 'new@example.com'") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM email_verifications WHERE user_id = 2") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM email_verifications WHERE token_hash = 'old'") != 0 ||
		countRows(t, db, "SELECT COUNT(*) FROM email_verifications WHERE user_id = 1 AND token_hash = 'keep'") != 1 {
		t.Fatal("expected only the new verification token and the other user's token")
	}
}

// A signup link followed after an admin suspended the pending account must
// confirm the email but leave the suspension in place.
func TestVerifyEmailKeepsSuspension(t *testing.T) {
	h, db := registerTestHandlers(t, "verify-email.db")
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
