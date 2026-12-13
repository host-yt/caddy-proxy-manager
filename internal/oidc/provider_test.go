package oidc

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	goOIDC "github.com/coreos/go-oidc/v3/oidc"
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

func TestOIDCHTTPClientRequiresHTTPS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/downgrade":
			http.Redirect(w, r, "http://"+r.Host+"/ok", http.StatusTemporaryRedirect)
		case "/secure-redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()

	client := oidcHTTPClient()
	// Use the fixture's trusted TLS transport in place of the public-only dialer.
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "127.0.0.1"
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	defer transport.CloseIdleConnections()
	client.Transport = httpsTransport{transport}
	for _, target := range []string{
		"http://idp.example.com/ok",
		"https://idp.example.com/downgrade",
	} {
		resp, err := client.Get(target)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "must use an absolute https URL") {
			t.Errorf("expected HTTPS rejection for %s, got %v", target, err)
		}
	}
	resp, err := client.Get("https://idp.example.com/secure-redirect")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("HTTPS redirect returned %d", resp.StatusCode)
	}
}

type discoveryResponse string

func (d discoveryResponse) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(string(d))),
	}, nil
}

func TestDiscoverRequiresSecureEndpoints(t *testing.T) {
	const issuer = "https://issuer.example.com"
	for _, tc := range []struct{ field, value string }{
		{},
		{"authorization_endpoint", "http://login.example.com"},
		{"token_endpoint", "http://token.example.com"},
		{"jwks_uri", "http://keys.example.com"},
		{"userinfo_endpoint", "http://profile.example.com"},
		{"jwks_uri", ""},
		{"authorization_endpoint", "//login.example.com"},
		{"token_endpoint", "https:/token"},
	} {
		t.Run(tc.field+"="+tc.value, func(t *testing.T) {
			metadata := map[string]string{
				"issuer":                 issuer,
				"authorization_endpoint": "https://login.example.com/auth",
				"token_endpoint":         "https://login.example.com/token",
				"jwks_uri":               "https://keys.example.com/jwks",
			}
			if tc.field != "" {
				metadata[tc.field] = tc.value
			}
			body, err := json.Marshal(metadata)
			if err != nil {
				t.Fatal(err)
			}
			ctx := goOIDC.ClientContext(t.Context(), &http.Client{Transport: discoveryResponse(body)})
			provider, _, err := discover(ctx, issuer)
			if tc.field == "" {
				if err != nil || provider == nil {
					t.Fatalf("valid discovery rejected: %v", err)
				}
			} else if provider != nil || err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("expected discovery to reject %s, got %v", tc.field, err)
			}
		})
	}
}
