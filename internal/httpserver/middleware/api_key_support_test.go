package middleware

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

// A support-owned key (issued before a demotion) must stay read-only on the
// API, whatever scopes it carries.
func TestAPIKeyAuthSupportKeyIsReadOnly(t *testing.T) {
	auth.SetHMACKey([]byte("test-key-do-not-use"))
	defer auth.SetHMACKey(nil)
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "apikey.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tokens := map[string]string{}
	for _, role := range []string{"support", "admin"} {
		res, err := db.Exec("INSERT INTO users (email, password_hash, role) VALUES (?, '', ?)", role+"@example.test", role)
		if err != nil {
			t.Fatal(err)
		}
		uid, _ := res.LastInsertId()
		tok, _, _, err := auth.CreateAPIKey(context.Background(), db, uid, "k", "routes,services,admin:write")
		if err != nil {
			t.Fatal(err)
		}
		tokens[role] = tok
	}
	h := APIKeyAuth(func() *sql.DB { return db })(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		role, method string
		want         int
	}{
		{"support", http.MethodGet, http.StatusNoContent},
		{"support", http.MethodPost, http.StatusForbidden},
		{"support", http.MethodPatch, http.StatusForbidden},
		{"support", http.MethodDelete, http.StatusForbidden},
		{"admin", http.MethodDelete, http.StatusNoContent},
	} {
		r := httptest.NewRequest(tc.method, "/api/v1/routes/1", nil)
		r.Header.Set("Authorization", "Bearer "+tokens[tc.role])
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.role, tc.method, w.Code, tc.want)
		}
	}
}
