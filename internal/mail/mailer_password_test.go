package mail

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"testing"

	_ "modernc.org/sqlite"
)

// A blank password in a test send may reuse the saved one only for the server
// and account it was saved for; anything else would hand it to a new host.
func TestSendTestWithBindsSavedPassword(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		"CREATE TABLE settings (`key` TEXT PRIMARY KEY, value TEXT, is_encrypted INTEGER DEFAULT 0)",
		`INSERT INTO settings (key, value) VALUES ('smtp.host', '127.0.0.1'), ('smtp.port', '1'),
		   ('smtp.encryption', 'none'), ('smtp.username', 'mailer'), ('smtp.password', 'saved-secret'),
		   ('smtp.from_email', 'ops@example.test')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	m := &Mailer{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	saved := Config{Host: "127.0.0.1", Port: 1, Encryption: "none", Username: "mailer", FromEmail: "ops@example.test"}

	for _, c := range []func(*Config){
		func(c *Config) { c.Host = "attacker.example.test" },
		func(c *Config) { c.Port = 2525 },
		func(c *Config) { c.Encryption = "tls" },
		func(c *Config) { c.Username = "other" },
	} {
		cfg := saved
		c(&cfg)
		if err := m.SendTestWith(ctx, cfg, "ops@example.test"); !errors.Is(err, ErrPasswordRequired) {
			t.Errorf("%+v: got %v, want ErrPasswordRequired", cfg, err)
		}
	}
	// Same server: the saved password is reused (the dial itself fails here).
	if err := m.SendTestWith(ctx, saved, "ops@example.test"); err == nil || errors.Is(err, ErrPasswordRequired) {
		t.Errorf("same server: got %v, want a dial error", err)
	}
	// A credential-less config never sends the saved password.
	if !m.SavedPasswordReusable(ctx, Config{Host: "relay.example.test"}) {
		t.Error("credential-less config must not require a password")
	}
}
