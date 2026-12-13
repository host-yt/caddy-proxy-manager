package sms

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

func TestSendRejectsStoredHTTPGateway(t *testing.T) {
	const endpoint = "http://gateway.example.com"
	for _, cfg := range []Config{
		{Provider: ProviderSMSAPI, SMSAPIBaseURL: endpoint, SMSAPIToken: "test-token"},
		{Provider: ProviderWebhook, WebhookURL: endpoint},
	} {
		t.Run(string(cfg.Provider), func(t *testing.T) {
			cfg.Enabled, cfg.From = true, "Test"
			sender := &Sender{cfg: &cfg}
			// A regression must not perform a real network request.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := sender.Send(ctx, "+12025550123", "test message"); !errors.Is(err, errGatewayHTTPS) {
				t.Fatalf("Send error = %v, want HTTPS requirement", err)
			}
		})
	}
}

type gatewayTestTransport func(*http.Request) (*http.Response, error)

func (f gatewayTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestGatewayHTTPClientRedirects(t *testing.T) {
	for _, tc := range []struct {
		name     string
		location string
		rejected error
	}{
		{name: "HTTP downgrade", location: "http://gateway.example.com/next", rejected: errGatewayHTTPS},
		{name: "private HTTPS host", location: "https://127.0.0.1/next", rejected: security.ErrSSRFBlocked},
		{name: "relative HTTPS redirect", location: "/next"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := gatewayHTTPClient()
			sends := 0
			client.Transport = gatewayTestTransport(func(req *http.Request) (*http.Response, error) {
				sends++
				if req.URL.Scheme != "https" {
					t.Errorf("attempted to send a request over %s", req.URL.Scheme)
				}
				body, err := io.ReadAll(req.Body)
				_ = req.Body.Close()
				if err != nil || string(body) != "message=test" || req.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("expected the original message and bearer header")
				}
				resp := &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: make(http.Header)}
				if sends == 1 {
					resp.StatusCode = http.StatusTemporaryRedirect
					resp.Header.Set("Location", tc.location)
				}
				return resp, nil
			})
			req, err := http.NewRequest(http.MethodPost, "https://gateway.example.com/send", strings.NewReader("message=test"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer test-token")
			resp, err := client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			wantSends := 2
			if tc.rejected != nil {
				wantSends = 1
			}
			if !errors.Is(err, tc.rejected) || sends != wantSends {
				t.Fatalf("Do error = %v, sends = %d; want error %v, sends = %d", err, sends, tc.rejected, wantSends)
			}
		})
	}
}
