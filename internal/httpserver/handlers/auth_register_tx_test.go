package handlers

import (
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

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

// A failed clients insert must roll back the user row, not leave an
// activatable account without a client record.
func TestRegisterSubmitAtomic(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		prev := store.Driver()
		store.SetDriver("sqlite3")
		t.Cleanup(func() { store.SetDriver(prev) })
		db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "registration.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		testRegisterSubmitAtomic(t, db, `CREATE TRIGGER w2_reg_fail BEFORE INSERT ON clients
			WHEN NEW.display_name LIKE 'regfail%' BEGIN SELECT RAISE(ABORT, 'test'); END`)
	})
	t.Run("MySQL", func(t *testing.T) {
		prev := store.Driver()
		store.SetDriver("mysql")
		t.Cleanup(func() { store.SetDriver(prev) })
		db := openTestDBHandlers(t)
		t.Cleanup(func() { _ = db.Close() })
		testRegisterSubmitAtomic(t, db, `CREATE TRIGGER w2_reg_fail BEFORE INSERT ON clients FOR EACH ROW
			BEGIN IF NEW.display_name LIKE 'regfail%' THEN SIGNAL SQLSTATE '45000'; END IF; END`)
	})
}

func testRegisterSubmitAtomic(t *testing.T, db *sql.DB, trigger string) {
	t.Helper()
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
	mustExec(trigger)
	t.Cleanup(func() { _, _ = db.Exec("DROP TRIGGER IF EXISTS w2_reg_fail") })

	h := &AuthHandlers{
		DB:        func() *sql.DB { return db },
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Templates: tpls,
	}
	submit := func(email, password string) *httptest.ResponseRecorder {
		form := url.Values{"email": {email}, "password": {password}, "confirm_password": {password}}
		r := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		// This handler test uses no peer IP so the independent rate gate
		// does not mask the registration response.
		r.RemoteAddr = ""
		w := httptest.NewRecorder()
		h.RegisterSubmit(w, r)
		return w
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

	if code := submit(bad, "correct-horse-1").Code; code != http.StatusInternalServerError {
		t.Fatalf("failing client insert: status %d, want 500", code)
	}
	if n := count("SELECT COUNT(*) FROM users WHERE email = ?", bad); n != 0 {
		t.Fatalf("user row left behind after rollback: %d", n)
	}

	fresh := submit(good, "correct-horse-1")
	if fresh.Code != http.StatusSeeOther {
		t.Fatalf("happy path: status %d, want 303", fresh.Code)
	}
	var hashBefore, hashAfter string
	if err := db.QueryRow("SELECT password_hash FROM users WHERE email = ?", good).Scan(&hashBefore); err != nil {
		t.Fatal(err)
	}
	duplicate := submit("  "+strings.ToUpper(good)+"  ", "different-password")
	if fresh.Code != duplicate.Code || fresh.Header().Get("Location") != duplicate.Header().Get("Location") || fresh.Body.String() != duplicate.Body.String() {
		t.Fatalf("responses differ: new = %d %q; existing = %d %q",
			fresh.Code, fresh.Header().Get("Location"), duplicate.Code, duplicate.Header().Get("Location"))
	}
	if err := db.QueryRow("SELECT password_hash FROM users WHERE email = ?", good).Scan(&hashAfter); err != nil {
		t.Fatal(err)
	}
	if hashAfter != hashBefore {
		t.Fatal("duplicate submission changed the existing password")
	}
	if n := count("SELECT COUNT(*) FROM users WHERE email = ? AND is_active = 0 AND email_verified = 0", good); n != 1 {
		t.Fatalf("pending accounts = %d, want 1", n)
	}
	if n := count("SELECT COUNT(*) FROM clients c JOIN users u ON u.id = c.user_id WHERE u.email = ?", good); n != 1 {
		t.Fatalf("client rows = %d, want 1", n)
	}
	if n := count("SELECT COUNT(*) FROM email_verifications v JOIN users u ON u.id = v.user_id WHERE u.email = ?", good); n != 1 {
		t.Fatalf("verify tokens = %d, want 1", n)
	}
}
