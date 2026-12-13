package oidc

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	goOIDC "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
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

func TestOIDCDecodedResponseLimit(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	keys := fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q}]}`, encode(publicKey))

	for _, tc := range []struct {
		name                            string
		discoveryOverflow, keysOverflow int
	}{
		{name: "at limit"},
		{name: "discovery exceeds limit", discoveryOverflow: 1},
		{name: "keys exceed limit", keysOverflow: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				issuer := "http://" + r.Host
				var doc string
				var overflow int
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					doc = fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q,"id_token_signing_alg_values_supported":["EdDSA"]}`, issuer, issuer+"/keys")
					overflow = tc.discoveryOverflow
				case "/keys":
					doc = keys
					overflow = tc.keysOverflow
				default:
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Encoding", "gzip")
				gz := gzip.NewWriter(w)
				// Use valid JSON padded with whitespace to check that an
				// oversized document fails even if its prefix parses.
				if _, err := io.WriteString(gz, doc+strings.Repeat(" ", maxOIDCResponseBytes+overflow-len(doc))); err != nil {
					t.Errorf("write fixture: %v", err)
				}
				if err := gz.Close(); err != nil {
					t.Errorf("close fixture: %v", err)
				}
			}))
			defer srv.Close()

			ctx := discoveryContext(context.Background())
			client := ctx.Value(oauth2.HTTPClient).(*http.Client)
			// Use the test server's loopback transport under the production limit.
			transport := client.Transport.(oidcResponseLimitTransport)
			transport.RoundTripper = srv.Client().Transport
			client.Transport = transport

			provider, err := goOIDC.NewProvider(ctx, srv.URL)
			if tc.discoveryOverflow != 0 {
				requireOIDCSizeError(t, err)
				return
			}
			if err != nil {
				t.Fatalf("discovery at limit: %v", err)
			}

			claims := fmt.Sprintf(`{"iss":%q,"sub":"test","aud":"test-client","exp":%d}`, srv.URL, time.Now().Add(time.Hour).Unix())
			jws := encode([]byte(`{"alg":"EdDSA"}`)) + "." + encode([]byte(claims))
			jws += "." + encode(ed25519.Sign(privateKey, []byte(jws)))
			// Verify with a separate context, as Exchange does. The provider
			// should reuse the discovery client for its signing key fetch.
			_, err = provider.Verifier(&goOIDC.Config{ClientID: "test-client"}).Verify(context.Background(), jws)
			if tc.keysOverflow != 0 {
				requireOIDCSizeError(t, err)
			} else if err != nil {
				t.Fatalf("JWKS at limit: %v", err)
			}
		})
	}
}

func requireOIDCSizeError(t *testing.T, err error) {
	t.Helper()
	// go-oidc formats body read errors without wrapping them.
	if err == nil || !strings.Contains(err.Error(), (&http.MaxBytesError{}).Error()) {
		t.Fatalf("expected response size error, got %v", err)
	}
}
