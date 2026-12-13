package handlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	_ "modernc.org/sqlite"
)

func TestSettingsWireguardRejectsMalformedAddresses(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE settings ("key" TEXT PRIMARY KEY, value TEXT, is_encrypted INTEGER)`); err != nil {
		t.Fatal(err)
	}
	h := &AdminHandlers{DB: func() *sql.DB { return db }}

	for _, field := range []string{"control_ip", "subnet"} {
		t.Run(field, func(t *testing.T) {
			form := url.Values{"control_ip": {"10.66.0.1"}, "subnet": {"10.66.0.0/24"}}
			form.Set(field, form.Get(field)+"\ninvalid")
			req := httptest.NewRequest(http.MethodPost, "/admin/settings/wireguard", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 1, Role: "super_admin"}))
			res := httptest.NewRecorder()
			h.SettingsWireguard(res, req)
			if res.Code != http.StatusSeeOther || !strings.HasPrefix(res.Header().Get("Location"), "/admin/settings?err=WireGuard") {
				t.Fatalf("expected validation redirect, got %d %q", res.Code, res.Header().Get("Location"))
			}
			var count int
			if err := db.QueryRow("SELECT COUNT(*) FROM settings").Scan(&count); err != nil || count != 0 {
				t.Fatalf("invalid request persisted settings: count=%d err=%v", count, err)
			}
		})
	}
}
