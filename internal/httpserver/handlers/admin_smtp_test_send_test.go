package handlers

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

var smtpSuperAdmin = &auth.Session{UserID: 1, Role: "super_admin", Email: "ops@example.test"}

func TestSMTPPasswordWriteFailureRollsBackHost(t *testing.T) {
	db := mtlsTLSEditDB(t)
	state, err := installstate.New(t.TempDir(), strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(store.UpsertSettingSQL(), "smtp.host", "original.example", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER reject_password BEFORE INSERT ON settings
		WHEN NEW.key = 'smtp.password' BEGIN SELECT RAISE(ABORT, 'write failed'); END`); err != nil {
		t.Fatal(err)
	}
	h := &AdminHandlers{DB: func() *sql.DB { return db }, State: state, Logger: slog.Default()}
	form := url.Values{"action": {"save"}, "host": {"new.example"}, "username": {"mailer"},
		"password": {"replacement"}, "encryption": {"tls"}, "from_email": {"ops@example.test"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/settings/smtp", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.SettingsSMTP(rec, req.WithContext(middleware.ContextWithSession(req.Context(), smtpSuperAdmin)))
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, "save") {
		t.Fatalf("expected save failure, got %q", loc)
	}
	var host string
	if err := db.QueryRow("SELECT value FROM settings WHERE `key`='smtp.host'").Scan(&host); err != nil || host != "original.example" {
		t.Fatalf("host = %q, err = %v, want original server", host, err)
	}
}

// Saving a new server or account with a blank password would keep the saved
// password and send it there on the next mail; the save must be refused.
func TestSettingsSMTPSaveRequiresPasswordForNewServer(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		"CREATE TABLE settings (`key` TEXT PRIMARY KEY, value TEXT, is_encrypted INTEGER DEFAULT 0)",
		`INSERT INTO settings (key, value) VALUES ('smtp.host', 'smtp.example.test'), ('smtp.port', '587'),
		   ('smtp.encryption', 'tls'), ('smtp.username', 'mailer'), ('smtp.password', 'saved-secret')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	// The binding must hold whether or not a mailer is wired.
	for _, mailer := range []*mail.Mailer{{DB: db, Logger: slog.Default()}, nil} {
		h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default(), Mailer: mailer}
		form := url.Values{"action": {"save"}, "host": {"attacker.example.test"}, "port": {"587"},
			"encryption": {"tls"}, "username": {"mailer"}, "from_email": {"ops@example.test"}}
		req := httptest.NewRequest(http.MethodPost, "/admin/settings/smtp", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(middleware.ContextWithSession(req.Context(), smtpSuperAdmin))
		rec := httptest.NewRecorder()
		h.SettingsSMTP(rec, req)
		if loc := rec.Header().Get("Location"); !strings.Contains(loc, "re-enter") {
			t.Errorf("mailer wired=%t: want password-required redirect, got %q", mailer != nil, loc)
		}
		var host string
		if err := db.QueryRow("SELECT value FROM settings WHERE `key` = 'smtp.host'").Scan(&host); err != nil || host != "smtp.example.test" {
			t.Errorf("mailer wired=%t: smtp.host = %q (err %v), want unchanged", mailer != nil, host, err)
		}
	}
}

// SMTP, SMS and OIDC carry password-reset mail, 2FA codes and sign-in for
// super_admins too, so a platform admin must not be able to repoint or test them.
func TestDeliveryAndSSOSettingsRequireSuperAdmin(t *testing.T) {
	h := &AdminHandlers{DB: func() *sql.DB { return nil }, Logger: slog.Default()}
	cases := []struct {
		name   string
		action string
		fn     http.HandlerFunc
	}{
		{"smtp save", "save", h.SettingsSMTP},
		{"smtp test", "test", h.SettingsSMTP},
		{"sms save", "", h.SettingsSMS},
		{"sms test", "", h.SettingsSMSTest},
		{"oidc test", "", h.SettingsOIDCTestDiscovery},
		{"database CA", "", h.SettingsDatabaseCandidate},
		{"database TLS", "", h.SettingsDatabaseEnableTLS},
	}
	for _, c := range cases {
		form := url.Values{"action": {c.action}, "host": {"attacker.example.test"}}
		req := httptest.NewRequest(http.MethodPost, "/admin/settings/x", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 3, Role: "admin"}))
		rec := httptest.NewRecorder()
		c.fn(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s by platform admin: status %d, want 403", c.name, rec.Code)
		}
	}
}

// A failed "Send test email" must not overwrite the live SMTP settings.
func TestSettingsSMTPTestDoesNotPersist(t *testing.T) {
	db := openTestDBHandlers(t)
	defer db.Close()
	ctx := context.Background()

	var prev sql.NullString
	_ = db.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key` = 'smtp.host'").Scan(&prev)
	h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default(),
		Mailer: &mail.Mailer{DB: db, Logger: slog.Default()}}
	if err := h.saveSettings(ctx, db, map[string]string{"smtp.host": "live.example.test"}, false); err != nil {
		t.Fatalf("seed: %v", err)
	}
	t.Cleanup(func() {
		if prev.Valid {
			_ = h.saveSettings(ctx, db, map[string]string{"smtp.host": prev.String}, false)
		} else {
			_, _ = db.ExecContext(ctx, "DELETE FROM settings WHERE `key` = 'smtp.host'")
		}
	})

	form := url.Values{"action": {"test"}, "host": {"127.0.0.1"}, "port": {"1"},
		"encryption": {"none"}, "from_email": {"ops@example.test"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/settings/smtp", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(middleware.ContextWithSession(req.Context(), smtpSuperAdmin))
	rec := httptest.NewRecorder()
	h.SettingsSMTP(rec, req)
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, "Test+failed") && !strings.Contains(loc, "Test%20failed") {
		t.Fatalf("expected failed test redirect, got %q", loc)
	}

	var host string
	if err := db.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key` = 'smtp.host'").Scan(&host); err != nil {
		t.Fatalf("select: %v", err)
	}
	if host != "live.example.test" {
		t.Fatalf("test send overwrote smtp.host: %q", host)
	}
}
