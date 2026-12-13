package sms

import "testing"

// SetSecrets on a cold cache must not install an empty config: that would
// leave the shared sender "disabled" for every later Send.
func TestSetSecretsDoesNotPoisonColdCache(t *testing.T) {
	s := New(nil, nil)
	s.SetSecrets("a", "b", "c", "d")
	if s.cfg != nil {
		t.Fatalf("SetSecrets installed a partial config: %+v", *s.cfg)
	}

	s.cfg = &Config{Enabled: true, Provider: ProviderWebhook, WebhookURL: "https://gw.example/"}
	s.SetSecrets("", "", "", "tok")
	if s.cfg.WebhookToken != "tok" || !s.cfg.Enabled {
		t.Fatalf("SetSecrets did not refresh a loaded config: %+v", *s.cfg)
	}
}
