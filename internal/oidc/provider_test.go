package oidc

import (
	"net/http"
	"strings"
	"testing"
)

func TestValidateIssuerRequiresHTTPS(t *testing.T) {
	for _, bad := range []string{
		"http://localhost-idp.example.com/",
		"http://localhost/",
		"http://127.0.0.1/",
		"ftp://idp.example.com/",
		"https://10.0.0.1/",
	} {
		if validateIssuer(bad) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if err := validateIssuer("https://idp.example.com/application/o/x/"); err != nil {
		t.Errorf("https issuer rejected: %v", err)
	}
}

func TestValidateTokenEndpoint(t *testing.T) {
	for _, bad := range []string{
		"http://idp.example.com/token",
		"/token",
		"https:/token",
		"https://10.0.0.1/token",
	} {
		if validateTokenEndpoint(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := validateTokenEndpoint("https://tokens.example.com/token"); err != nil {
		t.Errorf("HTTPS token endpoint rejected: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestOIDCHTTPClientRequiresHTTPS(t *testing.T) {
	const secureURL = "https://tokens.example.com/token"
	const clearURL = "http://tokens.example.com/token"
	tests := []struct {
		name     string
		initial  string
		status   int
		location string
		wantSent int
		wantErr  bool
	}{
		{"direct HTTP", clearURL, 0, "", 0, true},
		{"307 downgrade", secureURL, http.StatusTemporaryRedirect, clearURL, 1, true},
		{"308 downgrade", secureURL, http.StatusPermanentRedirect, clearURL, 1, true},
		{"HTTPS redirect", secureURL, http.StatusTemporaryRedirect, "/new-token", 2, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := oidcHTTPClient()
			transport := client.Transport.(httpsOnlyTransport)
			sent := 0
			transport.base = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				sent++
				if req.URL.Scheme != "https" {
					t.Errorf("cleartext request reached the underlying transport")
				}
				_ = req.Body.Close()
				res := &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       http.NoBody,
				}
				if sent == 1 && tc.location != "" {
					res.StatusCode = tc.status
					res.Header.Set("Location", tc.location)
				}
				return res, nil
			})
			client.Transport = transport
			res, err := client.Post(tc.initial, "application/x-www-form-urlencoded", strings.NewReader("grant_type=authorization_code"))
			if res != nil {
				_ = res.Body.Close()
			}
			if (err != nil) != tc.wantErr || sent != tc.wantSent {
				t.Fatalf("error = %v, requests sent = %d; want error = %v, requests sent = %d", err, sent, tc.wantErr, tc.wantSent)
			}
		})
	}
}
