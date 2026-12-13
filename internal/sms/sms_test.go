package sms

import (
	"context"
	"errors"
	"testing"
)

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

// A gateway URL stored before https became mandatory must be refused at send
// time, before any request carries the token or message in clear.
func TestSendRefusesPlainHTTPGateway(t *testing.T) {
	for _, cfg := range []Config{
		{Provider: ProviderWebhook, WebhookURL: "http://gw.example/send"},
		{Provider: ProviderSMSAPI, SMSAPIBaseURL: "http://api.smsapi.example", SMSAPIToken: "t"},
	} {
		cfg.Enabled, cfg.From = true, "Test"
		s := New(nil, nil)
		s.cfg = &cfg
		if err := s.Send(context.Background(), "+48500000000", "hi"); !errors.Is(err, ErrInsecureGateway) {
			t.Errorf("%s: err = %v, want ErrInsecureGateway", cfg.Provider, err)
		}
	}
	if IsHTTPSURL("http://gw.example") || !IsHTTPSURL("HTTPS://gw.example/x") {
		t.Error("IsHTTPSURL must accept https only")
	}
}
