package alert

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/sms"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/webhook"
)

// eachAlertDB runs fn on a fresh SQLite database and, when TEST_DB_DSN is set,
// on the shared migrated MariaDB. fn must only touch rows it created.
func eachAlertDB(t *testing.T, fn func(t *testing.T, db *sql.DB)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) { fn(t, openAlertDB(t)) })
	t.Run("mysql", func(t *testing.T) {
		dsn := os.Getenv("TEST_DB_DSN")
		if dsn == "" {
			if os.Getenv("TEST_DB_REQUIRE_MYSQL") == "1" {
				t.Fatal("TEST_DB_DSN not set")
			}
			t.Skip("TEST_DB_DSN not set")
		}
		prev := store.Driver()
		store.SetDriver("mysql")
		t.Cleanup(func() { store.SetDriver(prev) })
		db, err := sql.Open("mysql", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		db.SetMaxOpenConns(1) // session settings must stay on one connection
		if err := db.Ping(); err != nil {
			t.Fatal(err)
		}
		fn(t, db)
	})
}

func mustExec(t *testing.T, db *sql.DB, q string, args ...any) sql.Result {
	t.Helper()
	res, err := db.Exec(q, args...)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return res
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// fakeTelegram replaces the default transport, which sendTelegram uses.
func fakeTelegram(t *testing.T, f roundTrip) {
	t.Helper()
	prev := http.DefaultTransport
	http.DefaultTransport = f
	t.Cleanup(func() { http.DefaultTransport = prev })
}

func reply(code int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestAlertChannelPrecedence(t *testing.T) {
	eachAlertDB(t, func(t *testing.T, db *sql.DB) {
		ctx := t.Context()
		keys := []string{KeyAdminEmail, KeyAdminPhone, KeyTelegramChatID, KeyTelegramBotToken}
		clean := func() {
			for _, k := range keys {
				mustExec(t, db, "DELETE FROM settings WHERE `key` = ?", k)
			}
		}
		clean()
		t.Cleanup(func() {
			for _, k := range keys {
				_, _ = db.Exec("DELETE FROM settings WHERE `key` = ?", k)
			}
		})
		env := Config{AdminEmail: "env@example.com", AdminPhone: "+48111", TelegramChatID: "1", TelegramBotToken: "1:env"}
		e := &Evaluator{Cfg: env, Decrypt: func(s string) (string, error) {
			if plain, ok := strings.CutPrefix(s, "enc:"); ok {
				return plain, nil
			}
			return "", errors.New("bad ciphertext")
		}}
		check := func(step, email, phone, chat, token string, unreadable bool) {
			t.Helper()
			got := e.mergedCfg(ctx, db)
			if got.AdminEmail != email || got.AdminPhone != phone || got.TelegramChatID != chat ||
				got.TelegramBotToken != token || got.telegramTokenUnreadable != unreadable {
				t.Errorf("%s: got %q %q %q %q unreadable=%v", step,
					got.AdminEmail, got.AdminPhone, got.TelegramChatID, got.TelegramBotToken, got.telegramTokenUnreadable)
			}
		}
		set := func(key, val string, enc int) { mustExec(t, db, store.UpsertSettingSQL(), key, val, enc) }

		check("no rows", "env@example.com", "+48111", "1", "1:env", false)
		set(KeyAdminEmail, "", 0)
		set(KeyAdminPhone, " ", 0)
		set(KeyTelegramChatID, "", 0)
		set(KeyTelegramBotToken, "", 1)
		check("empty rows", "env@example.com", "+48111", "1", "1:env", false)
		set(KeyAdminEmail, "db@example.com", 0)
		set(KeyAdminPhone, "+48222", 0)
		set(KeyTelegramChatID, "-2", 0)
		set(KeyTelegramBotToken, "enc:2:db", 1)
		check("saved", "db@example.com", "+48222", "-2", "2:db", false)
		set(KeyTelegramBotToken, "broken", 1)
		check("unreadable token", "db@example.com", "+48222", "-2", "", true)
		e.Decrypt = nil
		check("no decryptor", "db@example.com", "+48222", "-2", "", true)
		if e.Cfg != env {
			t.Error("overlay changed the environment config")
		}
	})
}

func TestResolveAdminEmailFallsBackToSuperAdmin(t *testing.T) {
	db := openAlertDB(t)
	mustExec(t, db, `INSERT INTO users (email, password_hash, role, is_active) VALUES
		('off@example.com', 'x', 'super_admin', 0), ('admin@example.com', 'x', 'admin', 1), ('owner@example.com', 'x', 'super_admin', 1)`)
	e := &Evaluator{}
	resolve := func() string {
		t.Helper()
		got, err := e.resolveAdminEmail(t.Context(), db, e.mergedCfg(t.Context(), db))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := resolve(); got != "owner@example.com" {
		t.Errorf("recipient = %q", got)
	}
	mustExec(t, db, `UPDATE users SET is_active = 0`)
	if got := resolve(); got != "" {
		t.Errorf("recipient without an active owner = %q", got)
	}
}

// An alert whose recipient could not be read was not delivered.
func TestUnreadRecipientKeepsAlertPending(t *testing.T) {
	db := openAlertDB(t)
	e := &Evaluator{Mailer: &mail.Mailer{DB: db, Logger: slog.Default()}, Cfg: Config{CooldownSeconds: 1800}}
	a := Alert{RuleID: "backup_failed", Title: "t", Labels: map[string]string{"job_id": "1"}, once: true}
	pending := func() int {
		t.Helper()
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM alert_log WHERE dedupe_key LIKE '%|pending'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	mustExec(t, db, `ALTER TABLE users RENAME TO users_gone`)
	e.dispatch(t.Context(), db, e.Cfg, a)
	if pending() != 1 || countAlertLog(t, db, a.RuleID) != 1 {
		t.Fatal("alert marked delivered although its recipient was not read")
	}
	mustExec(t, db, `ALTER TABLE users_gone RENAME TO users`)
	mustExec(t, db, `UPDATE alert_log SET fired_at = (`+store.DateSubParam("HOUR")+`)`, 1)
	e.dispatch(t.Context(), db, e.Cfg, a)
	if pending() != 0 || countAlertLog(t, db, a.RuleID) != 1 {
		t.Error("alert not retried")
	}
}

func resultMap(rs []ChannelResult) map[string]ChannelResult {
	m := map[string]ChannelResult{}
	for _, r := range rs {
		m[r.Channel] = r
	}
	return m
}

func TestFireReportsRealResults(t *testing.T) {
	const token = "123456:SECRET-token-value"
	db := openAlertDB(t)
	dbf := func() *sql.DB { return db }
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	e := &Evaluator{DB: dbf, Logger: log}

	for ch, r := range resultMap(mustFire(t, e)) {
		if r.Status != StatusNotConfigured {
			t.Errorf("bare evaluator: %s = %+v", ch, r)
		}
	}

	e.Webhooks = webhook.New(dbf, nil, log)
	e.Mailer = &mail.Mailer{DB: db, Logger: log}
	e.SMS = sms.New(db, log)
	e.Cfg = Config{AdminEmail: "ops@example.com", AdminPhone: "+48555111222", TelegramBotToken: token, TelegramChatID: "7"}
	mustExec(t, db, `INSERT INTO webhook_endpoints (name, url, events) VALUES ('h', 'https://example.com/h', 'alert.*')`)

	fakeTelegram(t, func(*http.Request) (*http.Response, error) { return reply(200, `{"ok":true}`) })
	got := resultMap(mustFire(t, e))
	want := map[string]ChannelResult{
		ChannelWebhook:  {ChannelWebhook, StatusQueued, ""},
		ChannelEmail:    {ChannelEmail, StatusNotConfigured, "SMTP is not set up"},
		ChannelSMS:      {ChannelSMS, StatusNotConfigured, "SMS gateway is not set up"},
		ChannelTelegram: {ChannelTelegram, StatusSent, ""},
	}
	for ch, w := range want {
		if got[ch] != w {
			t.Errorf("%s = %+v, want %+v", ch, got[ch], w)
		}
	}
	var queued int
	if err := db.QueryRow(`SELECT COUNT(*) FROM webhook_deliveries WHERE event_type = 'alert.fired'`).Scan(&queued); err != nil || queued != 1 {
		t.Errorf("queued deliveries = %d, err = %v", queued, err)
	}

	// Nothing listens on port 1, so SMTP is refused.
	mustExec(t, db, store.UpsertSettingSQL(), "smtp.host", "127.0.0.1", 0)
	mustExec(t, db, store.UpsertSettingSQL(), "smtp.port", "1", 0)
	mustExec(t, db, store.UpsertSettingSQL(), "smtp.from_email", "panel@example.com", 0)
	fakeTelegram(t, func(r *http.Request) (*http.Response, error) {
		return reply(401, `{"ok":false,"description":"Unauthorized `+token+`"}`)
	})
	got = resultMap(mustFire(t, e))
	if got[ChannelEmail].Status != StatusFailed || got[ChannelTelegram].Status != StatusFailed ||
		!strings.Contains(got[ChannelTelegram].Reason, "HTTP 401") || strings.Contains(got[ChannelTelegram].Reason, token) {
		t.Errorf("email = %+v, telegram = %+v", got[ChannelEmail], got[ChannelTelegram])
	}

	// A transport error quotes the URL, and so does a token that breaks it.
	fakeTelegram(t, func(*http.Request) (*http.Response, error) { return nil, errors.New("no route") })
	for _, tok := range []string{token, token + "\n"} {
		e.Cfg.TelegramBotToken = tok
		if r := resultMap(mustFire(t, e))[ChannelTelegram]; r.Status != StatusFailed || strings.Contains(r.Reason, "SECRET") {
			t.Errorf("telegram = %+v", r)
		}
		e.dispatch(t.Context(), db, e.Cfg, Alert{RuleID: "r" + tok[len(tok)-1:], Severity: SeverityInfo})
	}
	if strings.Contains(logs.String(), "SECRET") {
		t.Errorf("bot token reached the log: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "alert not delivered") {
		t.Error("failed delivery was not logged")
	}
}

func mustFire(t *testing.T, e *Evaluator) []ChannelResult {
	t.Helper()
	rs, err := e.TestFire(t.Context(), Alert{RuleID: "test_fire", Severity: SeverityWarning, Title: "Test"})
	if err != nil || len(rs) != 4 {
		t.Fatalf("results = %+v, err = %v", rs, err)
	}
	return rs
}

// An unreadable saved token stops Telegram only.
func TestUnreadableTokenKeepsOtherChannels(t *testing.T) {
	db := openAlertDB(t)
	dbf := func() *sql.DB { return db }
	fakeTelegram(t, func(*http.Request) (*http.Response, error) {
		t.Error("Telegram was called")
		return reply(200, "{}")
	})
	mustExec(t, db, store.UpsertSettingSQL(), KeyTelegramBotToken, "ciphertext-x", 1)
	mustExec(t, db, `INSERT INTO webhook_endpoints (name, url, events) VALUES ('h', 'https://example.com/h', '*')`)
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	e := &Evaluator{DB: dbf, Logger: log, Webhooks: webhook.New(dbf, nil, log),
		Cfg:     Config{TelegramBotToken: "1:env", TelegramChatID: "7", CooldownSeconds: 60},
		Decrypt: func(string) (string, error) { return "", errors.New("bad key") }}
	e.dispatch(t.Context(), db, e.mergedCfg(t.Context(), db), Alert{RuleID: "x", Severity: SeverityInfo})
	var queued int
	if err := db.QueryRow(`SELECT COUNT(*) FROM webhook_deliveries`).Scan(&queued); err != nil || queued != 1 {
		t.Errorf("queued = %d, err = %v", queued, err)
	}
	if out := logs.String(); !strings.Contains(out, "cannot be decrypted") || strings.Contains(out, "ciphertext-x") {
		t.Errorf("log = %s", out)
	}
}

// A provider that ignores its context must not hold up the caller.
func TestFanoutReturnsAtDeadline(t *testing.T) {
	db := openAlertDB(t)
	entered, release := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(release) })
	fakeTelegram(t, func(*http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return nil, errors.New("late")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	got := resultMap((&Evaluator{}).fanout(ctx, db, Config{TelegramBotToken: "1:a", TelegramChatID: "7"}, Alert{}))
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
	<-entered // the sender has read the transport that cleanup restores
	if got[ChannelTelegram].Status != StatusFailed || got[ChannelTelegram].Reason != "timed out" || got[ChannelSMS].Status != StatusNotConfigured {
		t.Errorf("results = %+v", got)
	}
}

func TestFanoutSurvivesPanic(t *testing.T) {
	db := openAlertDB(t)
	fakeTelegram(t, func(*http.Request) (*http.Response, error) { panic("boom") })
	var logs bytes.Buffer
	e := &Evaluator{Logger: slog.New(slog.NewTextHandler(&logs, nil))}
	got := resultMap(e.fanout(t.Context(), db, Config{TelegramBotToken: "1:a", TelegramChatID: "7"}, Alert{}))
	if r := got[ChannelTelegram]; r.Status != StatusFailed || r.Reason != ReasonInternal {
		t.Errorf("telegram = %+v", r)
	}
	if got[ChannelSMS].Status != StatusNotConfigured || !strings.Contains(logs.String(), "boom") {
		t.Errorf("results = %+v, log = %s", got, logs.String())
	}
}

// The saved bot is unknown when settings cannot be read, so env must not be used.
func TestUnreadSettingsSkipTelegram(t *testing.T) {
	db := openAlertDB(t)
	mustExec(t, db, `ALTER TABLE settings RENAME TO settings_gone`)
	fakeTelegram(t, func(*http.Request) (*http.Response, error) {
		t.Error("Telegram was called")
		return reply(200, "{}")
	})
	e := &Evaluator{Cfg: Config{AdminEmail: "env@example.com", TelegramBotToken: "1:env", TelegramChatID: "7"}}
	cfg := e.mergedCfg(t.Context(), db)
	if cfg.AdminEmail != "env@example.com" {
		t.Errorf("e-mail = %q", cfg.AdminEmail)
	}
	if r := resultMap(e.fanout(t.Context(), db, cfg, Alert{}))[ChannelTelegram]; r.Status != StatusFailed || r.Reason != ReasonSettingsUnread {
		t.Errorf("telegram = %+v", r)
	}
}

func TestSendWebhooksKeepsPartialSuccess(t *testing.T) {
	db := openAlertDB(t)
	dbf := func() *sql.DB { return db }
	e := &Evaluator{Webhooks: webhook.New(dbf, nil, slog.Default())}
	mustExec(t, db, `INSERT INTO webhook_endpoints (id, name, url, events) VALUES
		(1, 'a', 'https://example.com/a', '*'), (2, 'b', 'https://example.com/b', '*')`)
	mustExec(t, db, `CREATE TRIGGER lose BEFORE INSERT ON webhook_deliveries WHEN NEW.endpoint_id = 2
		BEGIN SELECT RAISE(ABORT, 'boom'); END`)
	if status, reason := e.sendWebhooks(t.Context(), Alert{}); status != StatusQueued || reason != "" {
		t.Errorf("one of two queued: %s %q", status, reason)
	}
	mustExec(t, db, `UPDATE webhook_endpoints SET is_enabled = 0 WHERE id = 1`)
	if status, reason := e.sendWebhooks(t.Context(), Alert{}); status != StatusFailed || reason != ReasonNotQueued {
		t.Errorf("none queued: %s %q", status, reason)
	}
}

func TestSendEmailRetriesUnreadableSMTPSettings(t *testing.T) {
	db := openAlertDB(t)
	broken := openAlertDB(t)
	broken.Close()
	e := &Evaluator{Mailer: &mail.Mailer{DB: broken}}
	status, reason := e.sendEmail(t.Context(), db, Config{AdminEmail: "ops@example.com"}, Alert{})
	if status != StatusFailed || reason != ReasonSettingsUnread {
		t.Errorf("%s %q", status, reason)
	}
}
