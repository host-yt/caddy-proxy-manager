package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	mw "github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	_ "modernc.org/sqlite"
)

// Node tokens are header-only; documenting a query form leaks them into logs.
func TestAPIDocsNoQueryNodeToken(t *testing.T) {
	if strings.Contains(string(openapiSpec), "node_token") {
		t.Error("openapi.json still documents a node_token query parameter")
	}
}

// encoding/json keeps the last of duplicate keys, so a repeated path silently
// drops operations (POST /api/v1/services did). Walk the raw tokens instead.
func TestAPIDocsNoDuplicateKeys(t *testing.T) {
	dec := json.NewDecoder(bytes.NewReader(openapiSpec))
	var walk func(path string)
	walk = func(path string) {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, _ := dec.Token()
				key := k.(string)
				if seen[key] {
					t.Errorf("duplicate key %s/%s", path, key)
				}
				seen[key] = true
				walk(path + "/" + key)
			}
			_, _ = dec.Token()
		case json.Delim('['):
			for dec.More() {
				walk(path + "[]")
			}
			_, _ = dec.Token()
		}
	}
	walk("")

	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(openapiSpec, &doc); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"get", "post"} {
		if _, ok := doc.Paths["/api/v1/services"][m]; !ok {
			t.Errorf("/api/v1/services lost %s", m)
		}
	}
}

// specPaths runs Spec for a given session and returns the path set + server URL.
func specPaths(t *testing.T, sess *auth.Session) (map[string]bool, string) {
	t.Helper()
	hh := &APIDocsHandler{} // Legacy handler without a settings provider.
	req := httptest.NewRequest("GET", "http://panel.test/api-docs/openapi.json", nil)
	if sess != nil {
		req = req.WithContext(mw.ContextWithSession(req.Context(), sess))
	}
	rec := httptest.NewRecorder()
	hh.Spec(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	var doc struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	set := map[string]bool{}
	for p := range doc.Paths {
		set[p] = true
	}
	url := ""
	if len(doc.Servers) > 0 {
		url = doc.Servers[0].URL
	}
	return set, url
}

func TestAPIDocsAudienceFilter(t *testing.T) {
	// Server URL follows the browsed host, not the hardcoded example.
	pub, url := specPaths(t, nil)
	if url != "http://panel.test" {
		t.Errorf("server url = %q, want http://panel.test", url)
	}
	// Unauth: only public paths.
	if !pub["/api/v1/health"] || !pub["/api/wg/bootstrap"] {
		t.Error("public docs must include health + wg bootstrap")
	}
	for _, p := range []string{"/api/v1/services", "/api/v1/clients", "/api/v1/resellers", "/api/node/waf/events"} {
		if pub[p] {
			t.Errorf("unauth must NOT see %s", p)
		}
	}

	// Client: public + services/routes, nothing admin.
	cli, _ := specPaths(t, &auth.Session{Role: "client"})
	if !cli["/api/v1/services"] || !cli["/api/v1/routes"] {
		t.Error("client must see services + routes")
	}
	for _, p := range []string{"/api/v1/clients", "/api/v1/nodes", "/api/v1/resellers", "/api/node/geoip/mmdb"} {
		if cli[p] {
			t.Errorf("client must NOT see %s", p)
		}
	}

	// Reseller-admin: admin scope but not platform / node.
	res, _ := specPaths(t, &auth.Session{Role: "admin", ResellerID: 9})
	if !res["/api/v1/clients"] || !res["/api/v1/nodes"] || !res["/api/v1/services"] {
		t.Error("reseller-admin must see clients + nodes + services")
	}
	for _, p := range []string{"/api/v1/resellers", "/api/v1/provisioning/client", "/api/node/waf/events"} {
		if res[p] {
			t.Errorf("reseller-admin must NOT see %s", p)
		}
	}

	// Platform admin: everything.
	plat, _ := specPaths(t, &auth.Session{Role: "super_admin", ResellerID: 0})
	for _, p := range []string{"/api/v1/resellers", "/api/v1/reseller-plans", "/api/v1/provisioning/client", "/api/node/waf/events", "/api/v1/clients", "/api/v1/services"} {
		if !plat[p] {
			t.Errorf("platform admin must see %s", p)
		}
	}
}

func TestAPIDocsVisibility(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	h := &APIDocsHandler{DB: func() *sql.DB { return db }}
	check := func(name string, sess *auth.Session, want int) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			for path, serve := range map[string]http.HandlerFunc{
				"/api-docs":              h.Page,
				"/api-docs/openapi.json": h.Spec,
			} {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				if sess != nil {
					req = req.WithContext(mw.ContextWithSession(req.Context(), sess))
				}
				rec := httptest.NewRecorder()
				serve(rec, req)
				if rec.Code != want {
					t.Errorf("%s returned %d, want %d", path, rec.Code, want)
				}
			}
		})
	}
	exec := func(query string) {
		t.Helper()
		if _, err := db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}

	exec("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
	check("missing setting", nil, http.StatusOK)
	exec("INSERT INTO settings (key, value) VALUES ('apidocs.public_enabled', '1')")
	check("enabled", nil, http.StatusOK)
	exec("UPDATE settings SET value = '0' WHERE key = 'apidocs.public_enabled'")
	check("disabled", nil, http.StatusNotFound)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	check("lookup failure", nil, http.StatusNotFound)
	check("lookup failure with session", &auth.Session{Role: "admin"}, http.StatusOK)
	h.DB = func() *sql.DB { return nil }
	check("database unavailable", nil, http.StatusNotFound)
}
