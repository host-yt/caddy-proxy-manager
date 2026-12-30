package config

import (
	"strings"
	"testing"
)

func TestProductionPanelTransport(t *testing.T) {
	t.Setenv("APP_SECRET", strings.Repeat("x", 32))
	t.Setenv("INSTALLED", "false")
	t.Setenv("SESSION_COOKIE_SECURE", "false")
	t.Setenv("SESSION_COOKIE_SECURE_STRICT", "false")
	for _, env := range []string{"", "production", "unknown"} {
		t.Setenv("APP_ENV", env)
		for _, raw := range []string{"http://panel.example", "https:///panel", "https://user@panel.example"} {
			t.Setenv("APP_URL", raw)
			if _, err := Load(); err == nil {
				t.Errorf("env %q accepted %q", env, raw)
			}
		}
		t.Setenv("APP_URL", "https://panel.example")
		cfg, err := Load()
		if err != nil || !cfg.Security.SessionCookieSecure || !cfg.Security.SessionCookieSecureStrict {
			t.Fatalf("env %q must enforce strict secure cookies: %v", env, err)
		}
	}
	t.Setenv("APP_ENV", "development")
	t.Setenv("APP_URL", "http://localhost:8080")
	cfg, err := Load()
	if err != nil || cfg.Security.SessionCookieSecure || cfg.Security.SessionCookieSecureStrict {
		t.Fatalf("explicit HTTP development: %v", err)
	}
}
