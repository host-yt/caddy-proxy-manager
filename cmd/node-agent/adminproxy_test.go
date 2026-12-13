package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

const testProxyKey = "0123456789abcdef0123456789abcdef01"

// TestAdminProxy_RequiresTheKey: the whole point of the proxy is that reaching
// the port is no longer authorization.
func TestAdminProxy_RequiresTheKey(t *testing.T) {
	upstreamHit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	h := adminProxyHandler(adminProxyConfig{Key: testProxyKey, AdminURL: upstream.URL}, slog.Default())

	for _, tok := range []string{"", "Bearer ", "Bearer wrong", "Bearer " + testProxyKey[:20]} {
		req := httptest.NewRequest(http.MethodPost, "/load", strings.NewReader("{}"))
		if tok != "" {
			req.Header.Set("Authorization", tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("Authorization %q: status = %d, want 401", tok, rec.Code)
		}
	}
	if upstreamHit {
		t.Fatal("an unauthenticated request reached Caddy")
	}
}

func TestAdminProxyFullLoadPreservesNodeAdmin(t *testing.T) {
	for _, tc := range []struct {
		name, current string
	}{
		{"TCP", `{"admin":{"listen":"0.0.0.0:2019","enforce_origin":true,"origins":["localhost"],"config":{"persist":false}}}`},
		{"socket", `{"admin":{"listen":"unix//sockets/caddy-admin.sock|0660"}}`},
		{"defaults", `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			etag := `"/config/ 0123456789abcdef"`
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/config/":
					w.Header().Set("ETag", etag)
					_, _ = io.WriteString(w, tc.current)
				case r.Method == http.MethodPatch && r.URL.Path == "/config/":
					if got := r.Header.Get("If-Match"); got != etag {
						t.Errorf("If-Match = %q, want %q", got, etag)
					}
					want := make(map[string]any)
					_ = json.Unmarshal([]byte(tc.current), &want)
					want["apps"] = map[string]any{}
					var got map[string]any
					if err := json.NewDecoder(r.Body).Decode(&got); err != nil || !reflect.DeepEqual(got, want) {
						t.Errorf("config sent to Caddy = %v (decode error %v), want %v", got, err, want)
					}
					w.WriteHeader(http.StatusPreconditionFailed)
				default:
					t.Errorf("unexpected upstream request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer upstream.Close()

			h := adminProxyHandler(adminProxyConfig{Key: testProxyKey, AdminURL: upstream.URL}, slog.Default())
			rec := callAdminProxy(h, http.MethodPost, "/load", "application/json", `{"admin":null,"admiN":{"disabled":true},"apps":{}}`)
			if rec.Code != http.StatusPreconditionFailed {
				t.Fatalf("status = %d, want Caddy's 412", rec.Code)
			}
		})
	}
}

func TestAdminProxyRejectsUnvalidatedLoads(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected upstream mutation %s %s", r.Method, r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"admin":{"listen":"localhost:2019"}}`)
	}))
	defer upstream.Close()

	h := adminProxyHandler(adminProxyConfig{Key: testProxyKey, AdminURL: upstream.URL}, slog.Default())
	for _, tc := range []struct {
		contentType, body string
		status            int
	}{
		{"text/caddyfile", "{}", http.StatusUnsupportedMediaType},
		{"application/json", "null", http.StatusBadRequest},
		{"application/json", "{} {}", http.StatusBadRequest},
		{"application/json", "{}", http.StatusBadGateway}, // No upstream ETag.
	} {
		if got := callAdminProxy(h, http.MethodPost, "/load", tc.contentType, tc.body).Code; got != tc.status {
			t.Errorf("load %q (%s): status %d, want %d", tc.body, tc.contentType, got, tc.status)
		}
	}
}

func TestAdminProxyResolvesIDsOnlyInManagedRoutes(t *testing.T) {
	const etag = `"/config/apps/http/servers/srv0/routes 0123456789abcdef"`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == adminRoutesPath:
			w.Header().Set("ETag", etag)
			_, _ = io.WriteString(w, `[{"@id":"route_1"},{"@id":"route_2"},{"@id":"route_2"}]`)
		case r.Method == http.MethodPatch && r.URL.Path == adminRoutesPath+"/0":
			if got := r.Header.Get("If-Match"); got != etag {
				t.Errorf("If-Match = %q, want %q", got, etag)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected upstream request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer upstream.Close()
	h := adminProxyHandler(adminProxyConfig{Key: testProxyKey, AdminURL: upstream.URL}, slog.Default())
	for _, tc := range []struct {
		id, method string
		status     int
	}{
		{"route_1", http.MethodPatch, http.StatusNoContent},
		{"route_2", http.MethodDelete, http.StatusConflict},
		{"route_3", http.MethodDelete, http.StatusNotFound},
	} {
		if got := callAdminProxy(h, tc.method, "/id/"+tc.id, "application/json", "{}").Code; got != tc.status {
			t.Errorf("%s %s: status %d, want %d", tc.method, tc.id, got, tc.status)
		}
	}
}

func callAdminProxy(h http.Handler, method, path, contentType, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testProxyKey)
	req.Header.Set("Content-Type", contentType)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestAdminProxyAllowed pins the allow-list: a leaked key must not be able to
// stop the node or rewrite its admin configuration.
func TestAdminProxyAllowed(t *testing.T) {
	allowed := []struct{ method, path string }{
		{http.MethodPost, "/load"},
		{http.MethodGet, "/config/apps/http/servers/srv0/routes"},
		{http.MethodPost, "/config/apps/http/servers/srv0/routes"},
		{http.MethodPatch, "/config/apps/cache"},
		{http.MethodPatch, "/id/route_42"},
		{http.MethodDelete, "/id/route_42"},
		{http.MethodPost, "/souin-api/souin/"},
	}
	for _, c := range allowed {
		if !adminProxyAllowed(c.method, c.path) {
			t.Errorf("%s %s refused; the control plane needs it", c.method, c.path)
		}
	}
	refused := []struct{ method, path string }{
		{http.MethodPost, "/stop"},
		{http.MethodPost, "/config/"},
		{http.MethodPatch, "/config/admin/listen"},
		{http.MethodDelete, "/config/admin"},
		{http.MethodPatch, "/id/admin"},
		{http.MethodDelete, "/id/route_42/admin"},
		{http.MethodPost, "/adapt"},
		{http.MethodPut, "/config/apps"},
		{http.MethodGet, "/pki/ca/local"},
		{http.MethodPost, "/load/../stop"},
		{http.MethodDelete, "/config/../stop"},
		{http.MethodPost, "/"},
		{http.MethodGet, "/reverse_proxy/upstreams"},
	}
	for _, c := range refused {
		if adminProxyAllowed(c.method, c.path) {
			t.Errorf("%s %s allowed; it is outside what the panel does", c.method, c.path)
		}
	}
}

// TestAdminProxy_RefusesOutsideAllowListEvenWithKey pairs the unit above with
// the handler, so the check cannot be bypassed by the request path.
func TestAdminProxy_RefusesOutsideAllowListEvenWithKey(t *testing.T) {
	upstreamHit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
	}))
	defer upstream.Close()

	h := adminProxyHandler(adminProxyConfig{Key: testProxyKey, AdminURL: upstream.URL}, slog.Default())
	req := httptest.NewRequest(http.MethodPost, "/stop", nil)
	req.Header.Set("Authorization", "Bearer "+testProxyKey)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
	if upstreamHit {
		t.Error("/stop reached Caddy")
	}
}

// A misconfiguration must stop the agent, not start a listener that only looks
// authenticated.
func TestAdminProxyConfigValidation(t *testing.T) {
	ok := adminProxyConfig{Listen: "10.66.0.2:2021", Key: testProxyKey, AdminURL: "http://127.0.0.1:2019"}
	if err := ok.validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	bad := map[string]adminProxyConfig{
		"short key":       {Listen: "10.66.0.2:2021", Key: "tooshort", AdminURL: "http://127.0.0.1:2019"},
		"wildcard bind":   {Listen: "0.0.0.0:2021", Key: testProxyKey, AdminURL: "http://127.0.0.1:2019"},
		"v6 wildcard":     {Listen: ":::2021", Key: testProxyKey, AdminURL: "http://127.0.0.1:2019"},
		"port only":       {Listen: ":2021", Key: testProxyKey, AdminURL: "http://127.0.0.1:2019"},
		"not host:port":   {Listen: "10.66.0.2", Key: testProxyKey, AdminURL: "http://127.0.0.1:2019"},
		"bad upstream":    {Listen: "10.66.0.2:2021", Key: testProxyKey, AdminURL: "notaurl"},
		"https upstream":  {Listen: "10.66.0.2:2021", Key: testProxyKey, AdminURL: "https://127.0.0.1:2019"},
		"empty upstream":  {Listen: "10.66.0.2:2021", Key: testProxyKey, AdminURL: ""},
		"missing scheme2": {Listen: "10.66.0.2:2021", Key: testProxyKey, AdminURL: "127.0.0.1:2019"},
	}
	for name, c := range bad {
		if err := c.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// enabled() gates the whole feature: both halves or nothing.
	if (adminProxyConfig{}).enabled() {
		t.Error("empty config reported as enabled")
	}
	if (adminProxyConfig{Listen: "10.66.0.2:2021"}).enabled() {
		t.Error("listener without a key reported as enabled")
	}
	if !ok.enabled() {
		t.Error("fully configured proxy reported as disabled")
	}
}
