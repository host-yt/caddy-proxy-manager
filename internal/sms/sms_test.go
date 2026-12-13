package sms

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	_ "modernc.org/sqlite"
)

func TestSenderLoadsSavedConfiguration(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	state, err := installstate.New(t.TempDir(), strings.Repeat("a", 32))
	if err != nil {
		t.Fatal(err)
	}
	sender := New(db, nil)
	sender.State = state

	// A transient settings read failure must leave the sender able to retry.
	if _, err := sender.CurrentConfig(ctx); err == nil {
		t.Fatal("loading without a settings table succeeded")
	}

	if _, err := db.ExecContext(ctx, "CREATE TABLE settings (`key` TEXT, value TEXT, is_encrypted BOOL)"); err != nil {
		t.Fatal(err)
	}
	saveToken := func(token string) string {
		t.Helper()
		encrypted, err := state.Encrypt(token)
		if err != nil {
			t.Fatal(err)
		}
		return encrypted
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO settings VALUES
			('sms.enabled', '1', 0),
			('sms.provider', 'twilio', 0),
			('sms.from', 'sender-id', 0),
			('sms.twilio_account_sid', 'test-account', 0),
			('sms.twilio_auth_token', ?, 1)`, saveToken("test-token")); err != nil {
		t.Fatal(err)
	}

	cfg, err := sender.CurrentConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IsZero() || cfg.Provider != ProviderTwilio || cfg.From != "sender-id" ||
		cfg.TwilioAccountSID != "test-account" || cfg.TwilioAuthToken != "test-token" {
		t.Fatal("sender did not load the saved settings and decrypted token")
	}

	if _, err := db.ExecContext(ctx, "UPDATE settings SET value = ? WHERE `key` = 'sms.twilio_auth_token'", saveToken("rotated-token")); err != nil {
		t.Fatal(err)
	}
	sender.Invalidate()
	cfg, err = sender.CurrentConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IsZero() || cfg.TwilioAuthToken != "rotated-token" {
		t.Fatal("sender did not reload the rotated token after invalidation")
	}
}
