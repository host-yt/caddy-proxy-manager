package oidc

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestConfigJSONOmitsClientSecret(t *testing.T) {
	cfg := Config{ClientSecret: "test-client-secret"}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "ClientSecret") || strings.Contains(string(data), cfg.ClientSecret) {
		t.Fatal("OIDC config JSON must omit the decrypted client secret")
	}
}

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

type stubRT func(*http.Request) *http.Response

func (f stubRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

func TestTransportRequiresHTTPSAndCapsBody(t *testing.T) {
	var seen []string
	c := &http.Client{Transport: oidcTransport{stubRT(func(r *http.Request) *http.Response {
		seen = append(seen, r.URL.String())
		resp := &http.Response{StatusCode: 200, Header: http.Header{}, Request: r}
		switch r.URL.Path {
		case "/redirect":
			resp.StatusCode = http.StatusTemporaryRedirect
			resp.Header.Set("Location", "http://idp.example.com/token")
			resp.Body = io.NopCloser(strings.NewReader(""))
		case "/big":
			resp.Body = io.NopCloser(strings.NewReader(strings.Repeat("x", maxResponseBytes+1)))
		default:
			resp.Body = io.NopCloser(strings.NewReader(strings.Repeat("x", maxResponseBytes)))
		}
		return resp
	})}}

	// Direct http endpoint (e.g. a discovered http token_endpoint or jwks_uri).
	post := func(url string) error {
		resp, err := c.Post(url, "text/plain", strings.NewReader("secret"))
		if resp != nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if post("http://idp.example.com/token") == nil {
		t.Error("http request allowed")
	}
	// An https -> http redirect must not reach the http hop.
	if post("https://idp.example.com/redirect") == nil {
		t.Error("redirect to http followed")
	}
	if len(seen) != 1 || seen[0] != "https://idp.example.com/redirect" {
		t.Errorf("requests sent: %v", seen)
	}

	read := func(path string) error {
		resp, err := c.Get("https://idp.example.com" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, err = io.ReadAll(resp.Body)
		return err
	}
	if err := read("/ok"); err != nil {
		t.Errorf("body at limit: %v", err)
	}
	var tooBig *http.MaxBytesError
	if err := read("/big"); !errors.As(err, &tooBig) {
		t.Errorf("body over limit: err=%v, want MaxBytesError", err)
	}
}
