package mail

import (
	"strings"
	"testing"
)

func TestTemplatesRenderRecipientLanguage(t *testing.T) {
	data := func(lang string) map[string]any {
		return map[string]any{
			"Lang": lang, "AppName": "Acme", "Name": "Ann", "ResetURL": "https://p.example/r",
			"ExpiresMin": 30, "Code": "012345", "Purpose": "P", "Intro": "I", "IP": "192.0.2.1",
		}
	}
	m := &Mailer{}
	for _, c := range []struct{ tpl, lang, want string }{
		{"password_reset", "pl", "Cześć Ann,"},
		{"password_reset", "pl", "Link wygasa po 30 min."},
		{"password_reset", "en", "This link expires in 30 minutes."},
		{"password_reset", "", "Reset your password"},
		{"otp_code", "pl", `<html lang="pl">`},
		{"otp_code", "pl", "Kod jest ważny 30 min."},
		{"otp_code", "en", "It expires in 30 minutes."},
		{"otp_code", "", `<html lang="en">`},
	} {
		d := data(c.lang)
		if c.lang == "" {
			delete(d, "Lang")
		}
		html, _, err := m.render(c.tpl, d)
		if err != nil {
			t.Fatalf("%s/%q: %v", c.tpl, c.lang, err)
		}
		if !strings.Contains(html, c.want) || strings.Contains(html, "mail.reset") || strings.Contains(html, "mail.otp") || strings.Contains(html, "mail.greeting") || strings.Contains(html, "%!") {
			t.Errorf("%s/%q: missing %q", c.tpl, c.lang, c.want)
		}
	}
}
