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

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	_ "modernc.org/sqlite"
)

// A failed "Send test email" must not overwrite the live SMTP settings.
func TestSettingsSMTPTestDoesNotPersist(t *testing.T) {
	db := openTestDBHandlers(t)
	t.Cleanup(func() { db.Close() })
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

func TestSettingsSMTPBindsSavedPassword(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		driver := store.Driver()
		store.SetDriver("sqlite3")
		t.Cleanup(func() { store.SetDriver(driver) })
		checkSettingsSMTPPasswordBinding(t, func(t *testing.T) *sql.DB {
			db, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			return db
		})
	})
	t.Run("mysql", func(t *testing.T) {
		checkSettingsSMTPPasswordBinding(t, openTestDBHandlers)
	})
}

func checkSettingsSMTPPasswordBinding(t *testing.T, openDB func(*testing.T) *sql.DB) {
	t.Helper()
	for _, source := range []string{"database", "wizard"} {
		t.Run(source, func(t *testing.T) {
			db := openDB(t)
			defer db.Close()
			// Keep temporary tables on one connection and isolated from the
			// integration database's actual settings and audit log.
			db.SetMaxOpenConns(1)
			for _, ddl := range []string{
				"CREATE TEMPORARY TABLE settings (`key` VARCHAR(200) PRIMARY KEY, value TEXT, is_encrypted INTEGER)",
				"CREATE TEMPORARY TABLE audit_log (user_id BIGINT, actor_type TEXT, action TEXT, entity TEXT, entity_id TEXT, ip TEXT, user_agent TEXT, meta TEXT)",
			} {
				if _, err := db.Exec(ddl); err != nil {
					t.Fatal(err)
				}
			}
			state, err := installstate.New(t.TempDir(), "smtp-test-secret")
			if err != nil {
				t.Fatal(err)
			}
			const savedPassword = "synthetic-saved-password"
			original := mail.Config{Host: "original.example.test", Port: 587, Encryption: "tls",
				Username: "mailer", Password: savedPassword, FromEmail: "ops@example.test"}
			if source == "wizard" {
				cipher, err := state.Encrypt(savedPassword)
				if err != nil {
					t.Fatal(err)
				}
				st := state.Get()
				st.SMTP = &installstate.SMTPState{Host: original.Host, Port: original.Port, Encryption: original.Encryption,
					Username: original.Username, FromEmail: original.FromEmail, PasswordCipher: cipher}
				if err := state.Save(&st); err != nil {
					t.Fatal(err)
				}
			} else if err := mail.SaveConfig(context.Background(), db, state, original); err != nil {
				t.Fatal(err)
			}
			h := &AdminHandlers{DB: func() *sql.DB { return db }, State: state, Logger: slog.Default(),
				Mailer: &mail.Mailer{DB: db, State: state, Logger: slog.Default()}}

			post := func(action, field, value, password string) string {
				t.Helper()
				form := url.Values{"action": {action}, "host": {original.Host}, "port": {"587"},
					"encryption": {original.Encryption}, "username": {original.Username},
					"password": {password}, "from_email": {"updated@example.test"}}
				form.Set(field, value)
				req := httptest.NewRequest(http.MethodPost, "/admin/settings/smtp", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				h.SettingsSMTP(rec, req)
				location, err := url.QueryUnescape(rec.Header().Get("Location"))
				if err != nil {
					t.Fatal(err)
				}
				return location
			}

			for _, change := range []struct{ field, value string }{
				{"host", "different.example.test"}, {"port", "465"}, {"encryption", "none"}, {"username", "another-user"},
			} {
				for _, action := range []string{"test", "save"} {
					if loc := post(action, change.field, change.value, ""); !strings.Contains(loc, "enter the SMTP password") {
						t.Fatalf("%s with changed %s: expected password requirement, got %q", action, change.field, loc)
					}
				}
			}

			// An unchanged connection can retain its password while updating the sender.
			if loc := post("save", "host", original.Host, ""); !strings.Contains(loc, "SMTP saved") {
				t.Fatalf("save with unchanged connection: %q", loc)
			}
			assertStored := func(wantHost, wantPassword string) {
				t.Helper()
				var host, cipher, from string
				var encrypted bool
				for key, dst := range map[string]*string{"smtp.host": &host, "smtp.from_email": &from} {
					if err := db.QueryRow("SELECT value FROM settings WHERE `key` = ?", key).Scan(dst); err != nil {
						t.Fatal(err)
					}
				}
				if err := db.QueryRow("SELECT value, is_encrypted FROM settings WHERE `key` = 'smtp.password'").Scan(&cipher, &encrypted); err != nil {
					t.Fatal(err)
				}
				password, err := state.Decrypt(cipher)
				if err != nil || !encrypted || password != wantPassword || host != wantHost || from != "updated@example.test" {
					t.Fatal("unexpected saved SMTP destination, sender, or credential")
				}
			}
			assertStored(original.Host, savedPassword)

			const replacement = "synthetic-replacement-password"
			if loc := post("save", "host", "different.example.test", replacement); !strings.Contains(loc, "SMTP saved") {
				t.Fatalf("save with replacement password: %q", loc)
			}
			assertStored("different.example.test", replacement)
		})
	}
}
