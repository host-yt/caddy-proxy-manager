package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func postClientCreate(h *AdminHandlers, password string) string {
	form := url.Values{"display_name": {"Acme"}, "email": {"a@acme.test"}, "password": {password}}
	req := httptest.NewRequest("POST", "/admin/clients", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ClientsCreate(rec, req)
	return rec.Header().Get("Location")
}

func TestClientsCreateRejectsSSOOnlyInvite(t *testing.T) {
	_, db := registerTestHandlers(t, "invite.db")
	h := limitedAdminHandlers(db)
	h.Mailer = &mail.Mailer{DB: db, Logger: h.Logger}
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (?, 'admin@example.test', 'x', 'admin')", platformSess.UserID)
	packageExec(t, db, store.UpsertSettingSQL(), "smtp.host", "smtp.example.test", 0)
	packageExec(t, db, store.UpsertSettingSQL(), "smtp.from_email", "admin@example.test", 0)
	packageExec(t, db, store.UpsertSettingSQL(), "oidc.password_login_disabled", "1", 0)

	form := url.Values{"display_name": {"Acme"}, "email": {"a@acme.test"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/clients", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ClientsCreate(rec, req.WithContext(middleware.ContextWithSession(req.Context(), platformSess)))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected invitation policy redirect, got status %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, "err=Client+invitations+are+unavailable") || strings.Contains(loc, "flash=") {
		t.Fatalf("expected invitation policy warning, got %q", loc)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE email = 'a@acme.test'") != 0 ||
		countRows(t, db, "SELECT COUNT(*) FROM clients WHERE display_name = 'Acme'") != 0 ||
		countRows(t, db, "SELECT COUNT(*) FROM password_resets") != 0 {
		t.Fatal("blocked invitation created a user, client or reset token")
	}
}

// Empty password without SMTP must be rejected; a short one always.
func TestClientsCreateInviteNeedsSMTP(t *testing.T) {
	db := openLimitedAdminDB(t)
	if _, err := db.Exec("CREATE TABLE settings (`key` TEXT, value TEXT, is_encrypted INTEGER)"); err != nil {
		t.Fatal(err)
	}
	h := limitedAdminHandlers(db)
	h.Mailer = &mail.Mailer{DB: db, Logger: h.Logger}

	for _, pw := range []string{"", "short"} {
		if loc := postClientCreate(h, pw); !strings.Contains(strings.ToLower(loc), "password") {
			t.Errorf("pw %q: want password error, got %q", pw, loc)
		}
	}
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM users WHERE email='a@acme.test'").Scan(&n)
	if n != 0 {
		t.Errorf("user created despite rejection")
	}
}
