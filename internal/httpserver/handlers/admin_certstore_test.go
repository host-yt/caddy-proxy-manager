package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func TestValidCertStore(t *testing.T) {
	const panel = "redis:6379"
	for _, tc := range []struct {
		name, addr, user, pass, db, ca string
		ok                             bool
	}{
		{"ok", "10.66.0.1:6380", "caddy", "pw", "0", "", true},
		{"ipv6", "[fd00::1]:6379", "", "", "1", "", true},
		{"no port", "10.66.0.1", "", "", "0", "", false},
		{"url", "redis://h:6379", "", "", "0", "", false},
		{"port range", "h:70000", "", "", "0", "", false},
		{"panel redis", "REDIS:6379", "", "", "0", "", false},
		{"placeholder password", "h:6379", "", "{env.APP_SECRET}", "0", "", false},
		{"placeholder user", "h:6379", "{env.X}", "", "0", "", false},
		{"bad db", "h:6379", "", "", "-1", "", false},
		{"bad ca", "h:6379", "", "", "0", "not pem", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validCertStore(tc.addr, tc.user, tc.pass, tc.db, tc.ca, panel); (err == nil) != tc.ok {
				t.Errorf("err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestSettingsCertStore(t *testing.T) {
	db := mtlsTLSEditDB(t)
	st, err := installstate.New(t.TempDir(), strings.Repeat("x", 32))
	if err != nil {
		t.Fatal(err)
	}
	h := pushQueueHandlers(db)
	h.State = st
	if _, err := db.Exec(`UPDATE caddy_nodes SET shared_cert_storage = 1 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	post := func(role string, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/admin/settings/cert-storage", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(middleware.ContextWithSession(context.Background(), &auth.Session{UserID: 1, Role: role}))
		rec := httptest.NewRecorder()
		h.SettingsCertStore(rec, req)
		return rec
	}
	value := func(key string) string {
		return h.loadSettingsRaw(context.Background(), db, []string{key})[key]
	}

	form := url.Values{"redis_addr": {"10.66.0.1:6380"}, "redis_password": {"s3cret"}, "redis_tls": {"1"}}
	if rec := post("admin", form); rec.Code != http.StatusForbidden {
		t.Fatalf("admin got %d, want 403", rec.Code)
	}
	post("super_admin", form)
	key, pass := value("certstore.encryption_key"), value("certstore.redis_password")
	if key == "" || pass == "" || strings.Contains(pass, "s3cret") {
		t.Fatalf("secrets not sealed: key=%q password=%q", key, pass)
	}
	if plain, err := st.Decrypt(key); err != nil || len(plain) != 32 {
		t.Fatalf("encryption key must be 32 bytes, got %d (%v)", len(plain), err)
	}
	if countRows(t, db, `SELECT COUNT(*) FROM node_push_pending WHERE node_id = 1`) != 1 {
		t.Fatal("no push queued for the opted-in node")
	}

	// Re-saving keeps both secrets.
	form.Del("redis_password")
	post("super_admin", form)
	if value("certstore.encryption_key") != key || value("certstore.redis_password") != pass {
		t.Fatal("re-save replaced a stored secret")
	}
	// A new address drops the old password.
	form.Set("redis_addr", "10.66.0.9:6380")
	post("super_admin", form)
	if value("certstore.redis_password") != "" || value("certstore.encryption_key") != key {
		t.Fatal("address change must drop the password and keep the key")
	}
	// A failed read must stop the save, not pass for "no key yet".
	closed := mtlsTLSEditDB(t)
	_ = closed.Close()
	if _, _, err := currentCertStore(context.Background(), closed); err == nil {
		t.Fatal("read error swallowed")
	}
	post("super_admin", url.Values{})
	if value("certstore.redis_addr") != "" || value("certstore.encryption_key") != key {
		t.Fatal("switching off must clear the address and keep the key")
	}
}

// Both cards are super_admin only, and the node save keeps the flag for others.
func TestCertStorePagesAndNodeOptIn(t *testing.T) {
	db := mtlsTLSEditDB(t)
	tpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	h := pushQueueHandlers(db)
	h.Templates = tpls
	do := func(handler http.HandlerFunc, method, role string, form url.Values) string {
		req := httptest.NewRequest(method, "/x", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", "1")
		ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
		ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: 1, Role: role})
		rec := httptest.NewRecorder()
		handler(rec, req.WithContext(ctx))
		return rec.Body.String()
	}
	optedIn := func() int {
		return countRows(t, db, `SELECT COUNT(*) FROM caddy_nodes WHERE id = 1 AND shared_cert_storage = 1`)
	}
	setURL := func(u string) {
		if _, err := db.Exec(`UPDATE caddy_nodes SET api_url = ?, allow_unauthenticated_admin = 0 WHERE id = 1`, u); err != nil {
			t.Fatal(err)
		}
	}
	on := url.Values{"cert_storage_form": {"1"}, "shared_cert_storage": {"1"}}
	do(h.NodesUpdate, http.MethodPost, "admin", on)
	if optedIn() != 0 {
		t.Fatal("admin opted a node in")
	}
	setURL("http://edge.example.com:2019")
	do(h.NodesUpdate, http.MethodPost, "super_admin", on)
	if optedIn() != 0 {
		t.Fatal("node with an open admin API opted in")
	}
	setURL("http://edge.example.com:2021")
	do(h.NodesUpdate, http.MethodPost, "super_admin", on)
	if optedIn() != 1 {
		t.Fatal("super_admin opt-in not saved")
	}
	// A save without the section keeps the flag.
	do(h.NodesUpdate, http.MethodPost, "super_admin", url.Values{})
	if optedIn() != 1 {
		t.Fatal("unrelated save cleared the opt-in")
	}
	node := func() (u string, allow bool) {
		if err := db.QueryRow(`SELECT api_url, allow_unauthenticated_admin FROM caddy_nodes WHERE id = 1`).Scan(&u, &allow); err != nil {
			t.Fatal(err)
		}
		return u, allow
	}
	// A plain admin cannot redirect the store secrets elsewhere.
	for _, form := range []url.Values{
		{"api_url": {"http://evil.example.com:2021"}},
		{"api_url": {"http://EDGE.example.com:2021"}},
		{"allow_unauthenticated_admin": {"1"}},
	} {
		do(h.NodesUpdate, http.MethodPost, "admin", form)
		if u, allow := node(); u != "http://edge.example.com:2021" || allow {
			t.Fatalf("admin changed the endpoint with %v: %s %v", form, u, allow)
		}
	}
	// Unrelated edits still save, and a super_admin may repoint.
	do(h.NodesUpdate, http.MethodPost, "admin", url.Values{"api_url": {"http://edge.example.com:2021"}, "caddy_version": {"2.11.9"}})
	if countRows(t, db, `SELECT COUNT(*) FROM caddy_nodes WHERE id = 1 AND caddy_version = '2.11.9'`) != 1 {
		t.Fatal("unrelated admin edit refused")
	}
	do(h.NodesUpdate, http.MethodPost, "super_admin", url.Values{"api_url": {"http://edge2.example.com:2021"}})
	if u, _ := node(); u != "http://edge2.example.com:2021" {
		t.Fatalf("super_admin could not repoint: %s", u)
	}
	for _, page := range []struct {
		h      http.HandlerFunc
		marker string
	}{{h.SettingsPage, `name="redis_addr"`}, {h.NodesEdit, `name="shared_cert_storage"`}} {
		if body := do(page.h, http.MethodGet, "super_admin", nil); !strings.Contains(body, page.marker) || !strings.Contains(body, "</html>") {
			t.Errorf("super_admin page lacks %s or is truncated", page.marker)
		}
		if body := do(page.h, http.MethodGet, "admin", nil); strings.Contains(body, page.marker) {
			t.Errorf("admin sees %s", page.marker)
		}
	}
}
