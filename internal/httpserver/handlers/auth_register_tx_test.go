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
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

// A failed clients insert must roll back the user row, not leave an
// activatable account without a client record.
func TestRegisterSubmitAtomic(t *testing.T) {
	db := openTestDBHandlers(t)
	tpls, err := view.LoadAuthTemplates()
	if err != nil {
		t.Fatal(err)
	}
	mustExec := func(q string, args ...any) {
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	mustExec("REPLACE INTO settings (`key`, value) VALUES ('auth.allow_self_registration', '1')")
	mustExec("DROP TRIGGER IF EXISTS w2_reg_fail")
	mustExec(`CREATE TRIGGER w2_reg_fail BEFORE INSERT ON clients FOR EACH ROW
		BEGIN IF NEW.display_name LIKE 'regfail%' THEN SIGNAL SQLSTATE '45000'; END IF; END`)
	t.Cleanup(func() { _, _ = db.Exec("DROP TRIGGER IF EXISTS w2_reg_fail") })

	h := &AuthHandlers{
		DB:        func() *sql.DB { return db },
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Templates: tpls,
	}
	submit := func(email string, n int) int {
		form := url.Values{"email": {email}, "password": {"correct-horse-1"}, "confirm_password": {"correct-horse-1"}}
		r := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", n)
		w := httptest.NewRecorder()
		h.RegisterSubmit(w, r)
		return w.Code
	}
	count := func(q, email string) int {
		var n int
		if err := db.QueryRow(q, email).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	stamp := time.Now().UnixNano()
	bad := fmt.Sprintf("regfail%d@example.com", stamp)
	good := fmt.Sprintf("regok%d@example.com", stamp)
	t.Cleanup(func() {
		for _, e := range []string{bad, good} {
			_, _ = db.Exec("DELETE FROM email_verifications WHERE user_id IN (SELECT id FROM users WHERE email = ?)", e)
			_, _ = db.Exec("DELETE FROM clients WHERE display_name = ?", e)
			_, _ = db.Exec("DELETE FROM users WHERE email = ?", e)
		}
	})

	if code := submit(bad, int(stamp%200)+1); code != http.StatusInternalServerError {
		t.Fatalf("failing client insert: status %d, want 500", code)
	}
	if n := count("SELECT COUNT(*) FROM users WHERE email = ?", bad); n != 0 {
		t.Fatalf("user row left behind after rollback: %d", n)
	}

	if code := submit(good, int(stamp%200)+2); code != http.StatusSeeOther {
		t.Fatalf("happy path: status %d, want 303", code)
	}
	if n := count("SELECT COUNT(*) FROM clients c JOIN users u ON u.id = c.user_id WHERE u.email = ?", good); n != 1 {
		t.Fatalf("client rows = %d, want 1", n)
	}
	if n := count("SELECT COUNT(*) FROM email_verifications v JOIN users u ON u.id = v.user_id WHERE u.email = ?", good); n != 1 {
		t.Fatalf("verify tokens = %d, want 1", n)
	}
}

func TestVerifyEmailRespectsClientSuspension(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "signup.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	getDB := func() *sql.DB { return db }
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := &AuthHandlers{DB: getDB, Logger: logger}
	admin := &AdminHandlers{DB: getDB, Logger: logger}

	for _, suspend := range []bool{false, true} {
		t.Run(fmt.Sprintf("suspended=%t", suspend), func(t *testing.T) {
			ctx := context.Background()
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			email := fmt.Sprintf("signup-%t@example.com", suspend)
			insert := func(q string, args ...any) int64 {
				t.Helper()
				res, err := tx.ExecContext(ctx, q, args...)
				if err != nil {
					t.Fatal(err)
				}
				id, err := res.LastInsertId()
				if err != nil {
					t.Fatal(err)
				}
				return id
			}
			userID := insert("INSERT INTO users (email, password_hash, role, is_active, email_verified) VALUES (?, 'unused', 'client', 0, 0)", email)
			clientID := insert("INSERT INTO clients (user_id, display_name) VALUES (?, ?)", userID, email)
			token, err := createEmailVerifyToken(ctx, tx, userID)
			if err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}

			if suspend {
				form := url.Values{"action": {"suspend"}, "ids": {fmt.Sprint(clientID)}}
				r := httptest.NewRequest(http.MethodPost, "/admin/clients/bulk", strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r = r.WithContext(middleware.ContextWithSession(r.Context(), &auth.Session{Role: "super_admin"}))
				admin.ClientsBulk(httptest.NewRecorder(), r)
				var epoch int64
				if err := db.QueryRow("SELECT auth_epoch FROM users WHERE id = ?", userID).Scan(&epoch); err != nil || epoch != 1 {
					t.Fatalf("suspension epoch = %d, err = %v; want 1", epoch, err)
				}
			}

			w := httptest.NewRecorder()
			h.VerifyEmail(w, httptest.NewRequest(http.MethodGet, "/auth/verify?token="+url.QueryEscape(token), nil))
			var active, verified, used bool
			if err := db.QueryRow(`SELECT u.is_active, u.email_verified, (v.used_at IS NOT NULL)
				FROM users u JOIN email_verifications v ON v.user_id = u.id WHERE u.id = ?`, userID).Scan(&active, &verified, &used); err != nil {
				t.Fatal(err)
			}
			if want := !suspend; active != want || verified != want || used != want {
				t.Errorf("active = %t, verified = %t, token used = %t; want all %t", active, verified, used, want)
			}
			flash := "Email+verified"
			if suspend {
				flash = "Verification+link+invalid+or+expired"
			}
			if got := w.Header().Get("Location"); w.Code != http.StatusSeeOther || !strings.Contains(got, flash) {
				t.Errorf("verification returned %d, %q; want redirect with %q", w.Code, got, flash)
			}
		})
	}
}
