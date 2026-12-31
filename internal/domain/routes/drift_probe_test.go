package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
)

// Only an answer from Caddy says that an app is not mounted. A dropped
// connection or a proxy error taken for one reads as drift on a healthy node.
func TestDriftProbeFailedReadIsInconclusive(t *testing.T) {
	probe := func(rest http.HandlerFunc) error {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/config/apps/http/servers/srv0" {
				_, _ = w.Write([]byte(`{"routes":[]}`))
				return
			}
			rest(w, r)
		}))
		defer srv.Close()
		_, err := (&Service{}).actualNodeManifestHash(context.Background(), caddyapi.New(srv.URL))
		return err
	}
	if err := probe(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }); err == nil {
		t.Error("dropped connection read as an absent app")
	}
	if err := probe(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }); err == nil {
		t.Error("proxy failure read as an absent app")
	}
	for _, code := range []int{http.StatusBadRequest, http.StatusNotFound} {
		if err := probe(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }); err != nil {
			t.Errorf("status %d is an absent app: %v", code, err)
		}
	}
}
