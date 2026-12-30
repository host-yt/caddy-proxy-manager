package main

import (
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/config"
)

func TestRemoteAskURL(t *testing.T) {
	cfg := &config.Config{}
	cfg.App.URL = "https://public.example"
	for internal, want := range map[string]string{
		"":                      cfg.App.URL,
		"http://app:8080":       cfg.App.URL,
		"http://APP:8080/":      cfg.App.URL,
		"https://app:9443":      "https://app:9443",
		"https://app:8080":      "https://app:8080",
		"http://app:9443/":      "http://app:9443",
		"http://localhost:8080": cfg.App.URL,
		"http://127.0.0.1:8080": cfg.App.URL,
		"http://[::1]:8080":     cfg.App.URL,
		"http://manager:8080/":  "http://manager:8080",
		"http://10.66.0.1:8080": "http://10.66.0.1:8080",
		"https://private.panel": "https://private.panel",
	} {
		t.Setenv("APP_INTERNAL_URL", internal)
		if got := buildAskURL(cfg, true); got != want+"/internal/ask" {
			t.Errorf("remote ask for %q = %q", internal, got)
		}
	}
	t.Setenv("APP_INTERNAL_URL", "")
	if got := buildAskURL(cfg, false); got != "http://app:8080/internal/ask" {
		t.Errorf("local ask = %q", got)
	}
}
