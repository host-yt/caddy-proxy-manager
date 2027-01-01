package handlers

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

// otpLogoURL is the default logo for OTP emails. Empty by default (the template
// then falls back to the brand name as text); set a real URL via the
// branding.LogoURLDark / email_logo_url setting to show a logo image.
const otpLogoURL = ""

// sendOTPEmail translates the heading and introduction for the otp_code template.
//
// Nil-safe: returns nil if mailer is nil so callers can choose how to react
// (the login path should refuse the attempt; enrollment paths should flash).
func sendOTPEmail(ctx context.Context, m *mail.Mailer, db *sql.DB, r *http.Request,
	toEmail, name, code, purposeKey, introKey string, ttlMin int) error {
	if m == nil {
		return errEmailNotConfigured
	}
	appName := "Hostyt Proxy"
	logoURL := otpLogoURL
	panelURL := ""
	if db != nil {
		b := LoadBranding(ctx, db)
		if b.BrandName != "" {
			appName = b.BrandName
		}
		// Prefer dark logo (typically white-on-transparent) for OTP emails so
		// it renders correctly in dark-mode clients without filter tricks.
		if b.LogoURLDark != "" {
			logoURL = b.LogoURLDark
		}
	}
	ua := ""
	if r != nil {
		ua = truncateUA(r.UserAgent())
		panelURL = panelOrigin(r)
	}
	ip := ""
	if r != nil {
		ip = security.ClientIP(r)
	}
	lang := i18n.Recipient(ctx, db, toEmail, i18n.LangFromRequest(r))
	subject := fmt.Sprintf(i18n.T(lang, "otp.subject"), appName, code)
	return m.Send(ctx, toEmail, subject, "otp_code", map[string]any{
		"Lang":       lang,
		"AppName":    appName,
		"LogoURL":    logoURL,
		"PanelURL":   panelURL,
		"Name":       name,
		"Code":       code,
		"Purpose":    i18n.T(lang, purposeKey),
		"Intro":      i18n.T(lang, introKey),
		"ExpiresMin": ttlMin,
		"IP":         ip,
		"UserAgent":  ua,
	})
}

func truncateUA(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		return s[:117] + "…"
	}
	return s
}

func panelOrigin(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
		scheme = "http"
	}
	host := r.Host
	if host == "" {
		return ""
	}
	return scheme + "://" + host
}

type sentinelErr string

func (e sentinelErr) Error() string { return string(e) }

const errEmailNotConfigured sentinelErr = "email not configured"
