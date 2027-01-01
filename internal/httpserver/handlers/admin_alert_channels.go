package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/host-yt/caddy-proxy-manager/internal/alert"
	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
)

const alertChannelsPath = "/admin/settings#alerts"

var (
	telegramChatIDRe = regexp.MustCompile(`^(-?[1-9]\d{0,18}|@[A-Za-z][A-Za-z0-9_]{3,31})$`)
	telegramTokenRe  = regexp.MustCompile(`^\d{1,20}:[A-Za-z0-9_-]{10,100}$`)
)

// alertChannelsView backs the recipients form. Inputs hold only values saved
// in the panel; Env* is the environment value in use when the input is empty,
// so saving the form never copies the environment into the database. The bot
// token itself is never part of the view.
type alertChannelsView struct {
	Email, Phone, ChatID          string
	EnvEmail, EnvPhone, EnvChatID string
	TokenSaved, TokenFromEnv      bool
}

// loadAlertChannelsView returns an empty view unless the caller may edit it.
func (h *AdminHandlers) loadAlertChannelsView(ctx context.Context, r *http.Request, db *sql.DB) alertChannelsView {
	sess := middleware.SessionFromContext(r.Context())
	if sess == nil || sess.Role != "super_admin" || sess.IsImpersonating() {
		return alertChannelsView{}
	}
	kv := h.loadSettingsRaw(ctx, db, []string{
		alert.KeyAdminEmail, alert.KeyAdminPhone, alert.KeyTelegramChatID, alert.KeyTelegramBotToken,
	})
	v := alertChannelsView{
		Email: kv[alert.KeyAdminEmail], Phone: kv[alert.KeyAdminPhone], ChatID: kv[alert.KeyTelegramChatID],
		TokenSaved: kv[alert.KeyTelegramBotToken] != "",
	}
	if v.Email == "" {
		v.EnvEmail = h.AlertCfg.AdminEmail
	}
	if v.Phone == "" {
		v.EnvPhone = h.AlertCfg.AdminPhone
	}
	if v.ChatID == "" {
		v.EnvChatID = h.AlertCfg.TelegramChatID
	}
	v.TokenFromEnv = !v.TokenSaved && h.AlertCfg.TelegramBotToken != ""
	return v
}

// telegramAlertsConfigured reports whether a bot token and a chat are set,
// in the panel or in the environment.
func (h *AdminHandlers) telegramAlertsConfigured(ctx context.Context, db *sql.DB) bool {
	kv := h.loadSettingsRaw(ctx, db, []string{alert.KeyTelegramChatID, alert.KeyTelegramBotToken})
	return (kv[alert.KeyTelegramChatID] != "" || h.AlertCfg.TelegramChatID != "") &&
		(kv[alert.KeyTelegramBotToken] != "" || h.AlertCfg.TelegramBotToken != "")
}

// SettingsAlertChannels handles POST /admin/settings/alert-channels. An empty
// field clears the saved value; a field missing from the request is kept.
func (h *AdminHandlers) SettingsAlertChannels(w http.ResponseWriter, r *http.Request) {
	if ssoJumpDenied(w, r) {
		return
	}
	lang := i18n.LangFromRequest(r)
	fail := func(key string) {
		redirectWithFlash(w, r, alertChannelsPath, "", i18n.T(lang, key))
	}
	db := h.DB()
	if db == nil {
		fail("alch.err_no_db")
		return
	}
	if err := r.ParseForm(); err != nil {
		fail("alch.err_form")
		return
	}

	plain, secret := map[string]string{}, map[string]string{}
	for _, f := range []struct {
		field, key, errKey string
		valid              func(string) bool
	}{
		{"admin_email", alert.KeyAdminEmail, "alch.err_email", validAlertEmail},
		{"admin_phone", alert.KeyAdminPhone, "alch.err_phone", e164Re.MatchString},
		{"telegram_chat_id", alert.KeyTelegramChatID, "alch.err_chat", telegramChatIDRe.MatchString},
		{"telegram_bot_token", alert.KeyTelegramBotToken, "alch.err_token", telegramTokenRe.MatchString},
	} {
		if !r.PostForm.Has(f.field) {
			continue
		}
		raw := r.PostForm.Get(f.field)
		val := strings.TrimSpace(raw)
		if strings.ContainsFunc(raw, unicode.IsControl) || (val != "" && !f.valid(val)) {
			fail(f.errKey)
			return
		}
		if f.key != alert.KeyTelegramBotToken {
			plain[f.key] = val
			continue
		}
		if val == "" {
			continue // write-only field: blank keeps the saved token
		}
		enc, err := h.encryptSetting(val)
		if err != nil {
			fail("alch.err_encrypt")
			return
		}
		secret[f.key] = enc
	}
	// A new token wins over the remove checkbox.
	if _, typed := secret[alert.KeyTelegramBotToken]; !typed && r.PostForm.Get("telegram_bot_token_clear") == "1" {
		secret[alert.KeyTelegramBotToken] = ""
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	changed := h.changedAlertChannels(ctx, db, plain, secret)
	err := saveSettingsTx(ctx, db, plain, secret)
	if err != nil {
		// Two saves at once can deadlock on MariaDB; the loser rolled back.
		err = saveSettingsTx(ctx, db, plain, secret)
	}
	if err != nil {
		h.Logger.Error("alert channels: save", "err", err)
		fail("alch.err_save")
		return
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(middleware.SessionFromContext(r.Context())),
		Action: "admin.alert.channels.update", Entity: "settings", EntityID: "alert_channels",
		Meta: map[string]any{"changed": changed},
	})
	redirectWithFlash(w, r, alertChannelsPath, i18n.T(lang, "alch.saved"), "")
}

// changedAlertChannels names the settings a save is about to change.
func (h *AdminHandlers) changedAlertChannels(ctx context.Context, db *sql.DB, plain, secret map[string]string) []string {
	keys := []string{alert.KeyAdminEmail, alert.KeyAdminPhone, alert.KeyTelegramChatID, alert.KeyTelegramBotToken}
	cur := h.loadSettingsRaw(ctx, db, keys)
	changed := []string{}
	for _, k := range keys {
		next, ok := plain[k]
		if !ok {
			next, ok = secret[k]
		}
		if ok && next != cur[k] {
			changed = append(changed, k)
		}
	}
	return changed
}

func validAlertEmail(s string) bool {
	if len(s) > 254 {
		return false
	}
	addr, err := mail.ParseAddress(s)
	return err == nil && addr.Address == s // no display name
}

// AlertsTestFire handles POST /admin/alerts/test-fire: sends a test alert with
// the saved settings and reports what each channel did.
func (h *AdminHandlers) AlertsTestFire(w http.ResponseWriter, r *http.Request) {
	if ssoJumpDenied(w, r) {
		return
	}
	lang := i18n.LangFromRequest(r)
	back := "/admin/alerts"
	if r.FormValue("from") == "settings" {
		back = alertChannelsPath
	}
	if h.AlertEval == nil {
		redirectWithFlash(w, r, back, "", i18n.T(lang, "alch.test_unavailable"))
		return
	}
	results, err := h.AlertEval.TestFire(r.Context(), alert.Alert{
		RuleID:   "test_fire",
		Severity: alert.SeverityWarning,
		Title:    "HPG Alert Test",
		Detail:   "This is a test alert sent from the admin panel. No action is needed.",
		Labels:   map[string]string{"source": "manual_test"},
	})
	if err != nil {
		redirectWithFlash(w, r, back, "", i18n.T(lang, "alch.err_no_db"))
		return
	}
	outcome := map[string]any{}
	for _, res := range results {
		outcome[res.Channel] = res.Status
	}
	audit.Write(r.Context(), h.DB(), h.Logger, r, audit.Entry{
		UserID: actorUserID(middleware.SessionFromContext(r.Context())),
		Action: "admin.alert.test_fire", Entity: "alert", EntityID: "test_fire", Meta: outcome,
	})
	msg, ok := alertTestSummary(lang, results)
	if ok {
		redirectWithFlash(w, r, back, msg, "")
		return
	}
	redirectWithFlash(w, r, back, "", msg)
}

// alertReasonKeys translates the fixed reasons; provider errors are shown as is.
var alertReasonKeys = map[string]string{
	alert.ReasonTimeout:         "alch.why_timeout",
	alert.ReasonNoDatabase:      "alch.why_no_db",
	alert.ReasonNotQueued:       "alch.why_not_queued",
	alert.ReasonNoRecipient:     "alch.why_no_recipient",
	alert.ReasonNoSMTP:          "alch.why_no_smtp",
	alert.ReasonNoSMSGateway:    "alch.why_no_sms_gateway",
	alert.ReasonInsecureGateway: "alch.why_insecure_gateway",
	alert.ReasonTokenUnreadable: "alch.why_token_unreadable",
	alert.ReasonSettingsUnread:  "alch.why_settings_unread",
	alert.ReasonInternal:        "alch.why_internal",
	alert.ReasonNoToken:         "alch.why_no_token",
	alert.ReasonNoChat:          "alch.why_no_chat",
}

// alertTestSummary renders one line per result. ok is false when a channel
// failed or none delivered.
func alertTestSummary(lang string, results []alert.ChannelResult) (msg string, ok bool) {
	parts := make([]string, 0, len(results))
	delivered, failed := false, false
	for _, res := range results {
		part := i18n.T(lang, "alch.ch_"+res.Channel) + ": " + i18n.T(lang, "alch.res_"+res.Status)
		if reason := res.Reason; reason != "" {
			if key, ok := alertReasonKeys[reason]; ok {
				reason = i18n.T(lang, key)
			}
			part += " (" + reason + ")"
		}
		parts = append(parts, part)
		delivered = delivered || res.Status == alert.StatusSent || res.Status == alert.StatusQueued
		failed = failed || res.Status == alert.StatusFailed
	}
	prefix := "alch.test_result"
	if !delivered && !failed {
		prefix = "alch.test_none"
	}
	return i18n.T(lang, prefix) + " " + strings.Join(parts, "; "), delivered && !failed
}
