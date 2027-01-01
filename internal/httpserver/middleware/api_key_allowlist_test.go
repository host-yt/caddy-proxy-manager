package middleware

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func TestAPIKeyAuthAllowlist(t *testing.T) {
	auth.SetHMACKey([]byte("test-key-do-not-use"))
	defer auth.SetHMACKey(nil)
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "allow.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	h := APIKeyAuth(func() *sql.DB { return db })(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	call := func(token, remote string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/routes", nil)
		r.RemoteAddr = remote
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Forwarded-For", "203.0.113.9") // must be ignored here
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, role := range []string{"admin", "client"} {
		res, err := db.Exec("INSERT INTO users (email, password_hash, role) VALUES (?, '', ?)", role+"@example.test", role)
		if err != nil {
			t.Fatal(err)
		}
		uid, _ := res.LastInsertId()
		tok, id, prefix, err := auth.CreateAPIKey(context.Background(), db, uid, "k", "routes")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("UPDATE api_keys SET allowed_cidrs = '203.0.113.0/24' WHERE id = ?", id); err != nil {
			t.Fatal(err)
		}
		if w := call(tok, "203.0.113.9:4000"); w.Code != http.StatusNoContent {
			t.Fatalf("%s: allowed address got %d", role, w.Code)
		}
		denied, bad := call(tok, "198.51.100.1:4000"), call("hpg_"+prefix+"_wrong", "203.0.113.9:4000")
		if denied.Code != http.StatusUnauthorized || denied.Code != bad.Code || denied.Body.String() != bad.Body.String() ||
			len(denied.Header()) != len(bad.Header()) {
			t.Fatalf("%s: denied answer %d %q differs from bad key %d %q", role, denied.Code, denied.Body, bad.Code, bad.Body)
		}
		var uses, failures int
		var ip, meta string
		if err := db.QueryRow("SELECT use_count FROM api_keys WHERE id = ?", id).Scan(&uses); err != nil || uses != 1 {
			t.Fatalf("%s: use_count %d, err %v", role, uses, err)
		}
		if err := db.QueryRow("SELECT ip, meta FROM audit_log WHERE action = 'api_key.ip_denied'").Scan(&ip, &meta); err != nil {
			t.Fatal(err)
		}
		if ip != "198.51.100.1" || !strings.Contains(meta, prefix) {
			t.Fatalf("%s: audit ip %q meta %q", role, ip, meta)
		}
		if err := db.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'api_key.auth_failure'").Scan(&failures); err != nil || failures != 1 {
			t.Fatalf("%s: auth_failure rows %d, err %v", role, failures, err)
		}
		if _, err := db.Exec("DELETE FROM audit_log"); err != nil {
			t.Fatal(err)
		}
	}
}
