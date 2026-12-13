// Package mail wraps SMTP send with configurable host/port/auth and a
// settings-table-backed config that the admin can change at runtime.
package mail

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	gomail "github.com/wneessen/go-mail"

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

//go:embed templates/*.html.tmpl
var emailFS embed.FS

// Config is the runtime SMTP config; loaded from settings table on demand.
type Config struct {
	Host       string
	Port       int
	Encryption string // tls | ssl | none
	Username   string
	Password   string
	FromEmail  string
	FromName   string
}

// IsZero reports whether SMTP has been configured at all.
func (c Config) IsZero() bool {
	return c.Host == "" || c.FromEmail == ""
}

// Configured reports whether SMTP settings are complete enough to send.
func (m *Mailer) Configured(ctx context.Context) bool {
	cfg, err := m.loadConfig(ctx)
	return err == nil && !cfg.IsZero()
}

// Mailer renders + sends emails using settings stored in DB.
type Mailer struct {
	DB     *sql.DB
	State  *installstate.Manager
	Logger *slog.Logger

	tplOnce sync.Once
	tpl     *template.Template
	tplErr  error
}

// Send renders <name>.html.tmpl with `data` and sends to `to` with `subject`.
// Returns immediately if SMTP isn't configured (logs a warning).
func (m *Mailer) Send(ctx context.Context, to, subject, templateName string, data any) error {
	cfg, err := m.loadConfig(ctx)
	if err != nil {
		return fmt.Errorf("load smtp config: %w", err)
	}
	return m.sendWith(ctx, cfg, to, subject, templateName, data)
}

func (m *Mailer) sendWith(ctx context.Context, cfg Config, to, subject, templateName string, data any) error {
	if cfg.IsZero() {
		m.Logger.Warn("smtp not configured; email skipped", "to", to, "subject", subject)
		return errors.New("smtp not configured")
	}

	html, text, err := m.render(templateName, data)
	if err != nil {
		return err
	}

	msg := gomail.NewMsg()
	if err := msg.FromFormat(cfg.FromName, cfg.FromEmail); err != nil {
		return err
	}
	if err := msg.To(to); err != nil {
		return err
	}
	msg.Subject(subject)
	msg.SetBodyString(gomail.TypeTextPlain, text)
	msg.AddAlternativeString(gomail.TypeTextHTML, html)

	opts := []gomail.Option{
		gomail.WithPort(cfg.Port),
		gomail.WithTimeout(15 * time.Second),
	}
	switch cfg.Encryption {
	case "ssl":
		opts = append(opts, gomail.WithSSLPort(false))
	case "tls":
		opts = append(opts, gomail.WithTLSPolicy(gomail.TLSMandatory))
	default:
		opts = append(opts, gomail.WithTLSPolicy(gomail.NoTLS))
	}
	if cfg.Username != "" {
		opts = append(opts,
			gomail.WithSMTPAuth(gomail.SMTPAuthPlain),
			gomail.WithUsername(cfg.Username),
			gomail.WithPassword(cfg.Password),
		)
	}
	opts = append(opts, gomail.WithTLSConfig(&tls.Config{
		ServerName: cfg.Host,
		MinVersion: tls.VersionTLS12,
	}))

	client, err := gomail.NewClient(cfg.Host, opts...)
	if err != nil {
		return fmt.Errorf("smtp client: %w", err)
	}
	sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := client.DialAndSendWithContext(sendCtx, msg); err != nil {
		return fmt.Errorf("smtp send: %w", err)
	}
	m.Logger.Info("email sent", "to", to, "subject", subject)
	return nil
}

// SendTestWith sends the test message through cfg without persisting it.
func (m *Mailer) SendTestWith(ctx context.Context, cfg Config, to string) error {
	if cfg.Password == "" {
		cur, err := m.loadCurrentConfig(ctx)
		if err != nil {
			return fmt.Errorf("load smtp config: %w", err)
		}
		if err := cur.checkPasswordReuse(cfg); err != nil {
			return err
		}
		cfg.Password = cur.password(m.State)
	}
	if cfg.FromName == "" {
		cfg.FromName = "Hostyt Proxy"
	}
	return m.sendWith(ctx, cfg, to, "Hostyt Proxy — SMTP test", "test", map[string]any{
		"AppName": "Hostyt Proxy Gateway",
	})
}

// SaveConfig checks blank-password reuse and saves the entire SMTP config in
// one transaction so concurrent saves can't pair a password with another server.
func SaveConfig(ctx context.Context, db *sql.DB, state *installstate.Manager, cfg Config) error {
	m := Mailer{State: state}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	password, encrypted := cfg.Password, false
	if password == "" {
		cur, err := m.loadStoredConfig(ctx, tx)
		if err != nil {
			return err
		}
		if err := cur.checkPasswordReuse(cfg); err != nil {
			return err
		}
		password, encrypted = cur.Password, cur.passwordEncrypted
	} else {
		if state == nil {
			return errors.New("SMTP password encryption unavailable")
		}
		password, err = state.Encrypt(password)
		if err != nil {
			return fmt.Errorf("encrypt SMTP password: %w", err)
		}
		encrypted = true
	}
	for _, field := range []struct{ key, value string }{
		{"host", cfg.Host}, {"port", strconv.Itoa(cfg.Port)}, {"encryption", cfg.Encryption},
		{"username", cfg.Username}, {"from_email", cfg.FromEmail}, {"from_name", cfg.FromName},
	} {
		if _, err := tx.ExecContext(ctx, store.UpsertSettingSQL(), "smtp."+field.key, field.value, false); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, store.UpsertSettingSQL(), "smtp.password", password, encrypted); err != nil {
		return err
	}
	return tx.Commit()
}

type storedConfig struct {
	Config
	passwordEncrypted bool
}

func (c storedConfig) checkPasswordReuse(next Config) error {
	if c.Password != "" && (c.Host != next.Host || c.Port != next.Port ||
		c.Encryption != next.Encryption || c.Username != next.Username) {
		return errors.New("enter the SMTP password when changing the host, port, encryption, or username")
	}
	return nil
}

func (c storedConfig) password(state *installstate.Manager) string {
	if !c.passwordEncrypted {
		return c.Password
	}
	if state != nil {
		if dec, err := state.Decrypt(c.Password); err == nil {
			return dec
		}
	}
	return ""
}

func (m *Mailer) loadConfig(ctx context.Context) (Config, error) {
	cur, err := m.loadCurrentConfig(ctx)
	cur.Config.Password = cur.password(m.State)
	return cur.Config, err
}

func (m *Mailer) loadCurrentConfig(ctx context.Context) (storedConfig, error) {
	if m.DB == nil {
		return storedConfig{Config: Config{Port: 587, Encryption: "tls", FromName: "Hostyt Proxy"}}, nil
	}
	return m.loadStoredConfig(ctx, m.DB)
}

type configReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (m *Mailer) loadStoredConfig(ctx context.Context, db configReader) (storedConfig, error) {
	c := storedConfig{Config: Config{Port: 587, Encryption: "tls", FromName: "Hostyt Proxy"}}
	rows, err := db.QueryContext(ctx,
		"SELECT `key`, value, is_encrypted FROM settings WHERE `key` LIKE 'smtp.%'")
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		var enc bool
		if err := rows.Scan(&k, &v, &enc); err != nil {
			return c, err
		}
		if k != "smtp.password" && enc && m.State != nil {
			if dec, err := m.State.Decrypt(v); err == nil {
				v = dec
			} else {
				v = ""
			}
		}
		switch k {
		case "smtp.host":
			c.Host = v
		case "smtp.port":
			if n, err := strconv.Atoi(v); err == nil {
				c.Port = n
			}
		case "smtp.encryption":
			c.Encryption = v
		case "smtp.username":
			c.Username = v
		case "smtp.password":
			c.Password, c.passwordEncrypted = v, enc
		case "smtp.from_email":
			c.FromEmail = v
		case "smtp.from_name":
			if v != "" {
				c.FromName = v
			}
		}
	}
	if err := rows.Err(); err != nil {
		return c, err
	}
	// Fall back to the wizard's connection settings and credential together.
	if c.Host == "" && m.State != nil {
		if st := m.State.Get(); st.SMTP != nil {
			c.Host = st.SMTP.Host
			c.Port = st.SMTP.Port
			c.Encryption = st.SMTP.Encryption
			c.Username = st.SMTP.Username
			c.FromEmail = st.SMTP.FromEmail
			if st.SMTP.FromName != "" {
				c.FromName = st.SMTP.FromName
			}
			c.Password, c.passwordEncrypted = st.SMTP.PasswordCipher, true
		}
	}
	return c, nil
}

func (m *Mailer) render(name string, data any) (htmlBody, textBody string, err error) {
	m.tplOnce.Do(func() {
		m.tpl, m.tplErr = template.New("").ParseFS(emailFS, "templates/*.html.tmpl")
	})
	if m.tplErr != nil {
		return "", "", m.tplErr
	}
	var buf bytes.Buffer
	if err := m.tpl.ExecuteTemplate(&buf, name+".html.tmpl", data); err != nil {
		return "", "", err
	}
	html := buf.String()
	return html, htmlToText(html), nil
}

// htmlToText is a cheap text fallback — strips tags, collapses whitespace.
// Good enough for transactional emails; users with HTML clients see the real thing.
func htmlToText(s string) string {
	var out strings.Builder
	skip := false
	for _, r := range s {
		switch {
		case r == '<':
			skip = true
		case r == '>':
			skip = false
		case skip:
		default:
			out.WriteRune(r)
		}
	}
	lines := strings.Split(out.String(), "\n")
	cleaned := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" {
			cleaned = append(cleaned, l)
		}
	}
	return strings.Join(cleaned, "\n")
}
