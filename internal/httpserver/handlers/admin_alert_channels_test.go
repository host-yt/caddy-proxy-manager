package handlers

import (
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/alert"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/webhook"
)

const testBotToken = "123456789:AAfake-Token_value"

func alertChannelsFixture(t *testing.T) (*AdminHandlers, *sql.DB) {
	t.Helper()
	db := mtlsTLSEditDB(t)
	state, err := installstate.New(t.TempDir(), strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	h := editFormHandlers(t, db)
	h.State = state
	return h, db
}

func ownerSess() *auth.Session { return &auth.Session{UserID: 1, Role: "super_admin"} }

func flashOf(t *testing.T, rec *httptest.ResponseRecorder) (flash, errMsg string) {
	t.Helper()
	u, err := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusSeeOther || err != nil {
		t.Fatalf("status %d, location %q, err %v", rec.Code, rec.Header().Get("Location"), err)
	}
	return u.Query().Get("flash"), u.Query().Get("err")
}

func getPage(h http.HandlerFunc, sess *auth.Session) string {
	req := httptest.NewRequest(http.MethodGet, "/admin/settings", nil)
	rec := httptest.NewRecorder()
	h(rec, req.WithContext(middleware.ContextWithSession(req.Context(), sess)))
	return rec.Body.String()
}

func settingRow(t *testing.T, db *sql.DB, key string) (val string, enc bool) {
	t.Helper()
	err := db.QueryRow("SELECT value, is_encrypted FROM settings WHERE `key` = ?", key).Scan(&val, &enc)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	return val, enc
}

func TestAlertChannelsSaveChangeAndClear(t *testing.T) {
	h, db := alertChannelsFixture(t)
	save := func(form url.Values) (string, string) {
		t.Helper()
		return flashOf(t, packagePost(h.SettingsAlertChannels, ownerSess(), "1", form))
	}
	full := url.Values{"admin_email": {" ops@example.com "}, "admin_phone": {"+48555111222"},
		"telegram_chat_id": {"-1001234567890"}, "telegram_bot_token": {testBotToken}}
	if flash, errMsg := save(full); flash == "" || errMsg != "" {
		t.Fatalf("save: %q %q", flash, errMsg)
	}
	first, enc := settingRow(t, db, alert.KeyTelegramBotToken)
	if !enc || strings.Contains(first, testBotToken) {
		t.Fatal("token is not stored encrypted")
	}
	if plain, err := h.State.Decrypt(first); err != nil || plain != testBotToken {
		t.Fatalf("token does not decrypt: %v", err)
	}
	if v, enc := settingRow(t, db, alert.KeyAdminEmail); v != "ops@example.com" || enc {
		t.Fatalf("email row = %q encrypted=%v", v, enc)
	}

	// Blank keeps the token, empty fields clear, missing fields stay.
	save(url.Values{"admin_email": {""}, "telegram_chat_id": {"@ops_channel"}, "telegram_bot_token": {""}})
	if v, _ := settingRow(t, db, alert.KeyTelegramBotToken); v != first {
		t.Error("blank token replaced the saved one")
	}
	if v, _ := settingRow(t, db, alert.KeyAdminEmail); v != "" {
		t.Errorf("email not cleared: %q", v)
	}
	if v, _ := settingRow(t, db, alert.KeyAdminPhone); v != "+48555111222" {
		t.Errorf("missing phone field changed the value: %q", v)
	}
	var meta string
	if err := db.QueryRow(`SELECT meta FROM audit_log WHERE action = 'admin.alert.channels.update' ORDER BY id DESC LIMIT 1`).Scan(&meta); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(meta, alert.KeyAdminEmail) || !strings.Contains(meta, alert.KeyTelegramChatID) ||
		strings.Contains(meta, alert.KeyAdminPhone) || strings.Contains(meta, alert.KeyTelegramBotToken) || strings.Contains(meta, "ops_channel") {
		t.Errorf("audit meta = %s", meta)
	}

	save(url.Values{"telegram_bot_token_clear": {"1"}})
	if v, _ := settingRow(t, db, alert.KeyTelegramBotToken); v != "" {
		t.Error("token not removed")
	}

	// One bad field saves nothing.
	for field, bad := range map[string][]string{
		"admin_email":        {"nope", "Ops <ops@example.com>", "ops@example.com\r\nBcc: x@example.com", strings.Repeat("a", 250) + "@example.com"},
		"admin_phone":        {"600700800", "+0123", "+48 555", "+48555111222\n"},
		"telegram_chat_id":   {"abc", "@ab", "12x", "-"},
		"telegram_bot_token": {"nocolon", "123:short", "123456:aaaaaaaaaaaa/../x", testBotToken + "\n"},
	} {
		for _, v := range bad {
			form := url.Values{"admin_phone": {"+48999"}, "admin_email": {"new@example.com"}}
			form.Set(field, v)
			flash, errMsg := save(form)
			if flash != "" || errMsg == "" || strings.Contains(errMsg, v) {
				t.Errorf("%s=%q: flash %q err %q", field, v, flash, errMsg)
			}
			if got, _ := settingRow(t, db, alert.KeyAdminPhone); got != "+48555111222" {
				t.Fatalf("%s=%q was partly saved", field, v)
			}
		}
	}
}

func TestAlertTokenNeverRendered(t *testing.T) {
	h, db := alertChannelsFixture(t)
	const envToken = "987654321:EnvToken_value"
	h.AlertCfg = alert.Config{TelegramBotToken: envToken, TelegramChatID: "424242", AdminEmail: "env@example.com"}

	page := getPage(h.SettingsPage, ownerSess())
	if strings.Contains(page, envToken) || strings.Contains(getPage(h.AlertsPage, ownerSess()), envToken) {
		t.Error("environment token rendered")
	}
	if !strings.Contains(page, "env@example.com") || strings.Contains(page, `value="env@example.com"`) ||
		!strings.Contains(page, "A token from the environment is in use.") {
		t.Error("page does not say which values come from the environment")
	}

	packagePost(h.SettingsAlertChannels, ownerSess(), "1", url.Values{"telegram_bot_token": {testBotToken}, "admin_email": {"db@example.com"}})
	ciphertext, _ := settingRow(t, db, alert.KeyTelegramBotToken)
	page = getPage(h.SettingsPage, ownerSess())
	for _, body := range []string{page, getPage(h.AlertsPage, ownerSess())} {
		if ciphertext == "" || strings.Contains(body, testBotToken) || strings.Contains(body, ciphertext) || strings.Contains(body, envToken) {
			t.Error("saved token rendered")
		}
	}
	if !strings.Contains(page, `name="telegram_bot_token_clear"`) || !strings.Contains(page, `value="db@example.com"`) ||
		strings.Contains(page, "env@example.com") {
		t.Error("saved state not shown")
	}
}

func TestAlertChannelsRequireSuperAdmin(t *testing.T) {
	h, db := alertChannelsFixture(t)
	packagePost(h.SettingsAlertChannels, ownerSess(), "1", url.Values{"admin_email": {"private@example.com"}, "telegram_chat_id": {"424242"}})
	impersonating := ownerSess()
	impersonating.ImpersonatorUserID = 9
	for name, sess := range map[string]*auth.Session{
		"none": nil, "admin": {UserID: 3, Role: "admin"}, "support": {UserID: 3, Role: "support"},
		"reseller": {UserID: 3, Role: "reseller"}, "impersonating": impersonating,
	} {
		for _, fn := range []http.HandlerFunc{h.SettingsAlertChannels, h.AlertsTestFire} {
			if rec := packagePost(fn, sess, "1", url.Values{"admin_email": {"evil@example.com"}}); rec.Code != http.StatusForbidden {
				t.Errorf("%s: status %d", name, rec.Code)
			}
		}
		if sess == nil {
			continue
		}
		for _, body := range []string{getPage(h.SettingsPage, sess), getPage(h.AlertsPage, sess)} {
			if body == "" || strings.Contains(body, "private@example.com") || strings.Contains(body, "424242") {
				t.Errorf("%s: recipients visible", name)
			}
		}
		if name != "impersonating" && strings.Contains(getPage(h.SettingsPage, sess), "/admin/settings/alert-channels") {
			t.Errorf("%s: form visible", name)
		}
	}
	if v, _ := settingRow(t, db, alert.KeyAdminEmail); v != "private@example.com" {
		t.Errorf("email = %q", v)
	}
}

type telegramStub func() (*http.Response, error)

func (f telegramStub) RoundTrip(*http.Request) (*http.Response, error) { return f() }

func TestAlertTestReportsEachChannel(t *testing.T) {
	h, db := alertChannelsFixture(t)
	fire := func() (string, string) {
		t.Helper()
		return flashOf(t, packagePost(h.AlertsTestFire, ownerSess(), "1", url.Values{"from": {"settings"}}))
	}
	if flash, errMsg := fire(); flash != "" || errMsg == "" {
		t.Errorf("no evaluator reported success: %q", flash)
	}
	h.AlertEval = &alert.Evaluator{DB: h.DB, Logger: h.Logger, Decrypt: h.State.Decrypt, Webhooks: webhook.New(h.DB, h.State, h.Logger)}
	if flash, errMsg := fire(); flash != "" || !strings.Contains(errMsg, "No alert channel is set up.") {
		t.Errorf("nothing configured: %q %q", flash, errMsg)
	}

	packageExec(t, db, `INSERT INTO webhook_endpoints (name, url, events) VALUES ('h', 'https://example.com/h', '*')`)
	packagePost(h.SettingsAlertChannels, ownerSess(), "1", url.Values{"telegram_bot_token": {testBotToken}, "telegram_chat_id": {"42"}})
	prev := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prev })
	code := http.StatusOK
	http.DefaultTransport = telegramStub(func() (*http.Response, error) {
		return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"description":"` + testBotToken + `"}`))}, nil
	})
	flash, errMsg := fire()
	for _, want := range []string{"Webhooks: queued", "E-mail: not configured", "SMS: not configured", "Telegram: sent"} {
		if !strings.Contains(flash, want) {
			t.Errorf("flash %q has no %q (err %q)", flash, want, errMsg)
		}
	}
	code = http.StatusUnauthorized
	flash, errMsg = fire()
	if flash != "" || !strings.Contains(errMsg, "Telegram: failed (telegram: HTTP 401") || !strings.Contains(errMsg, "Webhooks: queued") ||
		strings.Contains(errMsg, testBotToken) {
		t.Errorf("failed channel: %q %q", flash, errMsg)
	}
}

func TestAlertTestSummaryIsTranslated(t *testing.T) {
	for reason := range alertReasonKeys {
		msg, ok := alertTestSummary("pl", []alert.ChannelResult{{Channel: alert.ChannelEmail, Status: alert.StatusFailed, Reason: reason}})
		if ok || strings.Contains(msg, reason) || strings.Contains(msg, "alch.") || !strings.Contains(msg, "błąd (") {
			t.Errorf("%q: %q", reason, msg)
		}
	}
	if msg, _ := alertTestSummary("pl", []alert.ChannelResult{{Channel: alert.ChannelSMS, Status: alert.StatusFailed, Reason: "HTTP 500"}}); !strings.Contains(msg, "(HTTP 500)") {
		t.Errorf("provider error lost: %q", msg)
	}
}
