package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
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
	post("super_admin", url.Values{})
	if value("certstore.redis_addr") != "" || value("certstore.encryption_key") != key {
		t.Fatal("switching off must clear the address and keep the key")
	}
}
