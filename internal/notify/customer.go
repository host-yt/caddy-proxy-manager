// Package notify glues the routes service to mail.Mailer + sms.Sender
// so route-lifecycle transitions can reach the owning client out of band.
// Both transports are nil-safe; unconfigured ones are skipped silently.
package notify

import (
	"context"
	"database/sql"
	"log/slog"

	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/sms"
)

// Customer notifies the operator's end customers. Implements the
// routes.CustomerNotifier interface.
type Customer struct {
	DB     func() *sql.DB
	Mail   *mail.Mailer
	SMS    *sms.Sender
	Logger *slog.Logger
}

// Notify resolves a client's email + phone and fans the message out.
// Failures are logged but never returned — notifications must not block
// or fail the calling lifecycle event (auto-failover, etc.).
func (c *Customer) Notify(ctx context.Context, clientID int64, subject, body string) {
	if c.DB == nil {
		return
	}
	db := c.DB()
	if db == nil {
		return
	}
	var email, lang string
	var phone sql.NullString
	if err := db.QueryRowContext(ctx,
		`SELECT u.email, u.phone_e164, u.lang
		   FROM clients cl JOIN users u ON u.id = cl.user_id WHERE cl.id = ?`,
		clientID).Scan(&email, &phone, &lang); err != nil {
		c.Logger.Debug("notify: client lookup", "client_id", clientID, "err", err)
		return
	}
	// Polish letters cut an SMS segment from 160 to 70 characters, so texts stay
	// English like the sign-in codes.
	short := subject
	subject, body = i18n.Message(lang, subject), i18n.Message(lang, body)
	if email != "" && c.Mail != nil {
		if err := c.Mail.Send(ctx, email, subject, "notice", map[string]any{
			"Subject": subject,
			"Body":    body,
		}); err != nil {
			c.Logger.Warn("notify: email send", "to", email, "err", err)
		}
	}
	if phone.Valid && phone.String != "" && c.SMS != nil {
		// SMS gets a stripped-down body — keep under 160 chars total.
		if r := []rune(short); len(r) > 140 {
			short = string(r[:140])
		}
		if err := c.SMS.Send(ctx, phone.String, short); err != nil {
			c.Logger.Debug("notify: sms send", "to", phone.String, "err", err)
		}
	}
}
