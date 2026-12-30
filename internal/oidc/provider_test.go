package oidc

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	goOIDC "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	_ "modernc.org/sqlite"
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

func TestOIDCCallbackChangeInvalidatesClientAndLoginState(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// A deliberately invalid scheme makes cache misses fail locally before discovery.
	if _, err := db.Exec(`CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, is_encrypted INTEGER);
		INSERT INTO settings VALUES ('oidc.enabled', '1', 0), ('oidc.issuer', 'http://issuer.example', 0),
		('oidc.client_id', 'panel', 0), ('oidc.redirect_url', 'https://panel.example/callback', 0)`); err != nil {
		t.Fatal(err)
	}
	s := &Service{DB: db}
	ctx := t.Context()
	start, err := s.loadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.loadedCfg, s.cacheTime = start, time.Now()
	s.provider = &goOIDC.Provider{}
	s.oauthCfg = &oauth2.Config{RedirectURL: start.RedirectURL}
	if _, client, _, err := s.currentConfig(ctx); err != nil || client != s.oauthCfg {
		t.Fatal("expected warm cache")
	}
	if _, err := db.Exec("UPDATE settings SET value = 'https://panel.example/other' WHERE key = 'oidc.redirect_url'"); err != nil {
		t.Fatal(err)
	}
	changed, client, _, err := s.currentConfig(ctx)
	if err == nil || client != nil || changed.LoginID == "" || changed.LoginID == start.LoginID {
		t.Fatal("new callback reused a cached OAuth client or login ID")
	}
	s.loadedCfg = changed
	s.oauthCfg = &oauth2.Config{RedirectURL: changed.RedirectURL}
	if _, _, err := s.Exchange(ctx, "code", "nonce", "verifier", start.LoginID); err == nil || !strings.Contains(err.Error(), "settings changed") {
		t.Fatalf("expected rejection before token exchange, got %v", err)
	}
}

func TestDiscoveryRequiresUsableLoginEndpoints(t *testing.T) {
	// Literal addresses keep the server-side host checks independent of DNS.
	const document = `{
		"issuer":"https://idp.example",
		"authorization_endpoint":"https://idp.example/authorize",
		"token_endpoint":"https://192.0.2.1:8443/token",
		"id_token_signing_alg_values_supported":["EdDSA"],
		"jwks_uri":"https://192.0.2.2/keys"
	}`
	const signingKeys = `{"keys":[{"kty":"OKP","crv":"Ed25519","use":"sig","x":"WGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY"}]}`
	probe := func(metadata string, keyStatus int, keys string) (DiscoveryProbe, error) {
		client := &http.Client{Transport: oidcTransport{stubRT(func(r *http.Request) *http.Response {
			status, body := http.StatusOK, metadata
			if r.URL.String() == "https://192.0.2.2/keys" && r.Method == http.MethodGet {
				status, body = keyStatus, keys
			}
			return &http.Response{
				StatusCode: status,
				Request:    r,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}
		})}}
		return probeDiscovery(t.Context(), "https://idp.example", client)
	}
	p, err := probe(document, http.StatusOK, signingKeys)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		endpoint, replacement, field string
	}{
		{p.AuthEndpoint, "/authorize", "authorization_endpoint"},
		{p.AuthEndpoint, "http://idp.example/authorize", "authorization_endpoint"},
		{p.TokenEndpoint, "http://idp.example/token", "token_endpoint"},
		{p.TokenEndpoint, "https:///token", "token_endpoint"},
		{p.TokenEndpoint, "https://192.0.2.1:65536/token", "token_endpoint"},
		{p.JWKSURI, "http://idp.example/keys", "jwks_uri"},
		{p.JWKSURI, "https://127.0.0.1/keys", "jwks_uri"},
	} {
		_, err := probe(strings.Replace(document, tc.endpoint, tc.replacement, 1), http.StatusOK, signingKeys)
		if err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("%s = %q: expected endpoint error, got %v", tc.field, tc.replacement, err)
		}
	}
	for _, tc := range []struct {
		name   string
		status int
		keys   string
	}{
		{"unavailable", http.StatusServiceUnavailable, signingKeys},
		{"malformed", http.StatusOK, `{"keys":[`},
		{"empty", http.StatusOK, `{"keys":[]}`},
		{"invalid key", http.StatusOK, `{"keys":[{"kty":"RSA"}]}`},
		{"encryption only", http.StatusOK, strings.Replace(signingKeys, "sig", "enc", 1)},
		{"oversized", http.StatusOK, signingKeys + strings.Repeat(" ", maxResponseBytes)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := probe(document, tc.status, tc.keys)
			if err == nil || !strings.Contains(err.Error(), "jwks_uri") {
				t.Fatalf("expected JWKS error, got %v", err)
			}
		})
	}
}
