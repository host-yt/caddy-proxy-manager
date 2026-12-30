package handlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
)

func TestWizardAdminSubmitOnce(t *testing.T) {
	wiz := newTestWizard(t)
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	wiz.db = db
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, password_hash TEXT,
		password_set INTEGER, role TEXT, full_name TEXT, is_active INTEGER)`); err != nil {
		t.Fatal(err)
	}
	submit := func(email, password string) *httptest.ResponseRecorder {
		form := url.Values{"email": {email}, "full_name": {"Admin"}, "password": {password}, "password_confirm": {password}}
		r := httptest.NewRequest(http.MethodPost, "/install/admin", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		wiz.AdminSubmit(w, r)
		return w
	}
	const password = "original password"
	results := make(chan int, 2)
	for _, email := range []string{"one@example.com", "two@example.com"} {
		go func() { results <- submit(email, password).Code }()
	}
	first, second := <-results, <-results
	if (first == http.StatusSeeOther) == (second == http.StatusSeeOther) {
		t.Fatalf("want exactly one redirect, got %d and %d", first, second)
	}
	var count int
	var email string
	if err := db.QueryRow("SELECT COUNT(*), MIN(email) FROM users WHERE role = 'super_admin'").Scan(&count, &email); err != nil {
		t.Fatal(err)
	}
	if admin := wiz.State.Get().Admin; count != 1 || admin == nil || admin.Email != email {
		t.Fatalf("admin count %d, email %q, state %+v", count, email, admin)
	}

	// Resume after a committed insert with no saved admin step.
	if err := wiz.State.Save(&installstate.State{CurrentStep: installstate.StepAdmin}); err != nil {
		t.Fatal(err)
	}
	if submit(email, "different password").Code == http.StatusSeeOther || wiz.State.Get().Admin != nil {
		t.Fatal("resumed with different credentials")
	}
	if _, err := db.Exec("UPDATE users SET is_active = 0"); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{email, "new@example.com"} {
		w := submit(address, password)
		body := w.Body.String()
		if w.Code != http.StatusOK || !strings.Contains(body, "Reactivate that account") || strings.Contains(body, "original email and password") {
			t.Fatalf("expected inactive account recovery instructions, got %d: %s", w.Code, body)
		}
	}
	var active int
	if err := db.QueryRow("SELECT COUNT(*), SUM(is_active) FROM users WHERE role = 'super_admin'").Scan(&count, &active); err != nil {
		t.Fatal(err)
	}
	if count != 1 || active != 0 || wiz.State.Get().Admin != nil {
		t.Fatal("wizard created, reactivated or resumed an inactive super admin")
	}
	if _, err := db.Exec("UPDATE users SET is_active = 1"); err != nil {
		t.Fatal(err)
	}
	if submit(email, password).Code != http.StatusSeeOther || wiz.State.Get().Admin == nil {
		t.Fatal("original admin could not resume")
	}
}
