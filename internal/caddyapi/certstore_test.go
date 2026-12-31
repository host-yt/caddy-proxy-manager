package caddyapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildNodeConfigCertStore(t *testing.T) {
	off := BuildNodeConfig(nil, NodeSettings{})
	if _, ok := off["storage"]; ok {
		t.Fatal("storage key emitted without a cert store")
	}
	full := CertStore{Address: "10.66.0.1:6380", Username: "caddy", Password: "pw", DB: "2",
		TLS: true, CAPEM: "PEM", EncryptionKey: strings.Repeat("k", 32)}
	for _, tc := range []struct {
		name  string
		store CertStore
		want  string
	}{
		{"tls and auth", full, `{"address":["10.66.0.1:6380"],"db":"2","encryption_key":"kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk","key_prefix":"hpg-certs","module":"redis","password":"pw","tls_enabled":true,"tls_insecure":false,"tls_server_certs_pem":"PEM","username":"caddy"}`},
		// A CA without TLS is meaningless and must not switch TLS on.
		{"plain", CertStore{Address: "r:6379", DB: "0", CAPEM: "PEM", EncryptionKey: "k"}, `{"address":["r:6379"],"db":"0","encryption_key":"k","key_prefix":"hpg-certs","module":"redis"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(BuildNodeConfig(nil, NodeSettings{CertStore: &tc.store})["storage"])
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != tc.want {
				t.Errorf("storage = %s\nwant      %s", b, tc.want)
			}
		})
	}
}

// An unreachable certificate store must not read as a refused config: WAF
// isolation reacts to ErrConfigRejected by probing and quarantining rules.
func TestLoadStorageFailureIsNotConfigRejection(t *testing.T) {
	for _, tc := range []struct {
		body     string
		rejected bool
	}{
		{`{"error":"loading config: loading new config: loading storage module: loading module 'redis': dial tcp: refused"}`, false},
		{`{"error":"loading config: loading new config: loading http app module: unknown directive"}`, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, tc.body, http.StatusBadRequest)
		}))
		err := New(srv.URL).Load(context.Background(), map[string]any{})
		srv.Close()
		if err == nil || errors.Is(err, ErrConfigRejected) != tc.rejected {
			t.Errorf("body %s: err = %v, want rejected=%v", tc.body, err, tc.rejected)
		}
	}
}
