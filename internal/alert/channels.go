package alert

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"runtime/debug"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/host-yt/caddy-proxy-manager/internal/sms"
	"github.com/host-yt/caddy-proxy-manager/internal/webhook"
)

// Settings keys for the alert recipients. A non-empty value overrides the
// matching ALERT_* environment variable. The token row is encrypted.
const (
	KeyAdminEmail       = "alert.admin_email"
	KeyAdminPhone       = "alert.admin_phone"
	KeyTelegramChatID   = "alert.telegram_chat_id"
	KeyTelegramBotToken = "alert.telegram_bot_token" //nolint:gosec // settings key, not a credential
)

// Channel names in ChannelResult.
const (
	ChannelWebhook  = "webhook"
	ChannelEmail    = "email"
	ChannelSMS      = "sms"
	ChannelTelegram = "telegram"
)

// Channel outcomes in ChannelResult.
const (
	StatusSent          = "sent"
	StatusQueued        = "queued"
	StatusFailed        = "failed"
	StatusNotConfigured = "not_configured"
)

// Fixed reasons in ChannelResult, which the panel translates. Any other reason
// is the provider's own error text.
const (
	ReasonTimeout         = "timed out"
	ReasonNoDatabase      = "database not connected"
	ReasonNotQueued       = "could not be queued"
	ReasonNoRecipient     = "no recipient"
	ReasonNoSMTP          = "SMTP is not set up"
	ReasonNoSMSGateway    = "SMS gateway is not set up"
	ReasonInsecureGateway = "SMS gateway URL must use https://"
	ReasonTokenUnreadable = "saved bot token cannot be decrypted" //nolint:gosec // status text, not a credential
	ReasonSettingsUnread  = "saved alert settings could not be read"
	ReasonInternal        = "internal error"
	ReasonNoToken         = "bot token is missing" //nolint:gosec // status text, not a credential
	ReasonNoChat          = "chat ID is missing"
)

// ChannelResult is what happened to one alert on one channel. Reason is short
// and carries no secrets.
type ChannelResult struct {
	Channel string
	Status  string
	Reason  string
}

// testTimeout bounds TestFire. It stays below the 30 s HTTP request timeout.
const testTimeout = 20 * time.Second

const maxReasonRunes = 160

// overlayChannels applies the recipients saved in the panel on top of env.
// When they cannot be read, Telegram is skipped: the env bot may not be the one
// in use. E-mail and SMS keep the env values, since both reach the operator and
// a lost alert is worse than one at the older address.
func (e *Evaluator) overlayChannels(ctx context.Context, db *sql.DB, cfg *Config) {
	rows, err := db.QueryContext(ctx,
		"SELECT `key`, value, is_encrypted FROM settings WHERE `key` IN (?,?,?,?)",
		KeyAdminEmail, KeyAdminPhone, KeyTelegramChatID, KeyTelegramBotToken)
	if err != nil {
		e.warn("alert channel settings not read", "err", err)
		cfg.telegramSettingsUnread = true
		return
	}
	defer rows.Close()
	for rows.Next() {
		var key, val string
		var encrypted bool
		if err := rows.Scan(&key, &val, &encrypted); err != nil {
			e.warn("alert channel setting not read", "err", err)
			cfg.telegramSettingsUnread = true
			continue
		}
		if val = strings.TrimSpace(val); val == "" {
			continue
		}
		switch key {
		case KeyAdminEmail:
			cfg.AdminEmail = val
		case KeyAdminPhone:
			cfg.AdminPhone = val
		case KeyTelegramChatID:
			cfg.TelegramChatID = val
		case KeyTelegramBotToken:
			if encrypted {
				val = e.decryptToken(val)
			}
			// Never fall back to the env token here: alerts would silently
			// leave through a different bot.
			cfg.TelegramBotToken = val
			cfg.telegramTokenUnreadable = val == ""
		}
	}
	if err := rows.Err(); err != nil {
		e.warn("alert channel settings not fully read", "err", err)
		cfg.telegramSettingsUnread = true
	}
}

// decryptToken returns "" when the saved token cannot be read.
func (e *Evaluator) decryptToken(ciphertext string) string {
	if e.Decrypt == nil {
		return ""
	}
	plain, err := e.Decrypt(ciphertext)
	if err != nil {
		return ""
	}
	return plain
}

// fanout sends a on every channel in parallel and returns one result per
// channel in a fixed order. It returns when ctx ends even if a provider hangs.
func (e *Evaluator) fanout(ctx context.Context, db *sql.DB, cfg Config, a Alert) []ChannelResult {
	senders := []struct {
		channel string
		send    func() (status, reason string)
	}{
		{ChannelWebhook, func() (string, string) { return e.sendWebhooks(ctx, a) }},
		{ChannelEmail, func() (string, string) { return e.sendEmail(ctx, db, cfg, a) }},
		{ChannelSMS, func() (string, string) { return e.sendSMS(ctx, cfg, a) }},
		{ChannelTelegram, func() (string, string) { return e.sendTelegramAlert(ctx, cfg, a) }},
	}
	type outcome struct {
		i              int
		status, reason string
	}
	// Buffered, so a sender that outlives ctx can still finish and exit.
	done := make(chan outcome, len(senders))
	results := make([]ChannelResult, len(senders))
	for i, s := range senders {
		results[i] = ChannelResult{Channel: s.channel, Status: StatusFailed, Reason: ReasonTimeout}
		go func() {
			// A panic here is outside the ticker's guard and would stop the panel.
			o := outcome{i, StatusFailed, ReasonInternal}
			defer func() {
				if p := recover(); p != nil {
					e.warn("alert sender panicked", "channel", s.channel, "panic", p, "stack", string(debug.Stack()))
				}
				done <- o
			}()
			o.status, o.reason = s.send()
		}()
	}
	apply := func(o outcome) { results[o.i].Status, results[o.i].Reason = o.status, o.reason }
	for range senders {
		select {
		case o := <-done:
			apply(o)
		case <-ctx.Done():
			// Keep results that arrived together with the deadline.
			for {
				select {
				case o := <-done:
					apply(o)
				default:
					return results
				}
			}
		}
	}
	return results
}

func (e *Evaluator) sendWebhooks(ctx context.Context, a Alert) (status, reason string) {
	if e.Webhooks == nil {
		return StatusNotConfigured, ""
	}
	queued, err := e.Webhooks.Queue(ctx, eventAlertFired, map[string]any{
		"rule_id":  a.RuleID,
		"severity": string(a.Severity),
		"title":    a.Title,
		"detail":   a.Detail,
		"labels":   a.Labels,
	})
	switch {
	case queued > 0:
		// A retry would duplicate these; Queue already logged the lost ones.
		return StatusQueued, ""
	case errors.Is(err, webhook.ErrNoDatabase):
		return StatusFailed, ReasonNoDatabase
	case err != nil:
		return StatusFailed, ReasonNotQueued
	}
	return StatusNotConfigured, ""
}

func (e *Evaluator) sendEmail(ctx context.Context, db *sql.DB, cfg Config, a Alert) (status, reason string) {
	if e.Mailer == nil {
		return StatusNotConfigured, ""
	}
	to, err := e.resolveAdminEmail(ctx, db, cfg)
	if ctx.Err() != nil {
		return StatusFailed, ReasonTimeout
	}
	if err != nil {
		// Failed, not "no recipient": a once-only alert is then sent again.
		e.warn("alert recipient not read", "err", err)
		return StatusFailed, ReasonSettingsUnread
	}
	if to == "" {
		return StatusNotConfigured, ReasonNoRecipient
	}
	configured, err := e.Mailer.CheckConfigured(ctx)
	if ctx.Err() != nil {
		return StatusFailed, ReasonTimeout
	}
	if err != nil {
		e.warn("smtp settings not read", "err", err)
		return StatusFailed, ReasonSettingsUnread
	}
	if !configured {
		return StatusNotConfigured, ReasonNoSMTP
	}
	if err := e.Mailer.Send(ctx, to, "[HPG Alert] "+a.Title, "alert", map[string]any{"Alert": a}); err != nil {
		return StatusFailed, failReason(err, "")
	}
	return StatusSent, ""
}

func (e *Evaluator) sendSMS(ctx context.Context, cfg Config, a Alert) (status, reason string) {
	if e.SMS == nil || cfg.AdminPhone == "" {
		return StatusNotConfigured, ""
	}
	gateway, err := e.SMS.CurrentConfig(ctx)
	if err != nil {
		return StatusFailed, failReason(err, "")
	}
	if gateway.IsZero() {
		return StatusNotConfigured, ReasonNoSMSGateway
	}
	if err := e.SMS.Send(ctx, cfg.AdminPhone, "[HPG] "+a.Title+": "+a.Detail); err != nil {
		if errors.Is(err, sms.ErrInsecureGateway) {
			return StatusFailed, ReasonInsecureGateway
		}
		return StatusFailed, failReason(err, "")
	}
	return StatusSent, ""
}

func (e *Evaluator) sendTelegramAlert(ctx context.Context, cfg Config, a Alert) (status, reason string) {
	switch {
	case cfg.telegramSettingsUnread:
		return StatusFailed, ReasonSettingsUnread
	case cfg.telegramTokenUnreadable:
		return StatusFailed, ReasonTokenUnreadable
	case cfg.TelegramBotToken == "" && cfg.TelegramChatID == "":
		return StatusNotConfigured, ""
	case cfg.TelegramBotToken == "":
		return StatusNotConfigured, ReasonNoToken
	case cfg.TelegramChatID == "":
		return StatusNotConfigured, ReasonNoChat
	}
	if err := sendTelegram(ctx, cfg.TelegramBotToken, cfg.TelegramChatID, telegramText(a)); err != nil {
		return StatusFailed, failReason(err, cfg.TelegramBotToken)
	}
	return StatusSent, ""
}

// failReason turns a provider error into one short line that is safe to log
// and to show. URLs are dropped because gateways can carry a token in them.
func failReason(err error, secret string) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return ReasonTimeout
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	msg := err.Error()
	if secret != "" {
		msg = strings.ReplaceAll(msg, secret, "[redacted]")
	}
	return shorten(msg, maxReasonRunes)
}

// shorten makes s a single valid UTF-8 line of at most limit runes.
func shorten(s string, limit int) string {
	s = strings.Join(strings.FieldsFunc(strings.ToValidUTF8(s, "?"), func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit]) + "..."
}

func (e *Evaluator) warn(msg string, args ...any) {
	if e.Logger != nil {
		e.Logger.Warn(msg, args...)
	}
}
