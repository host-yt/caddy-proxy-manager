package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestClientCreateReturnsBothIDs(t *testing.T) {
	db := mtlsTLSEditDB(t)
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (9, 'owner@example.test', 'x', 'super_admin')")
	h := &APIHandlers{DB: func() *sql.DB { return db }, Logger: discardLoggerWP3()}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", strings.NewReader(
		`{"name":"Acme","email":"new@example.test","password":"correct-horse-1"}`))
	ctx := middleware.ContextWithAPICaller(req.Context(), &middleware.APICaller{UserID: 9, Role: "super_admin"})
	rec := httptest.NewRecorder()
	h.ClientCreate(rec, req.WithContext(ctx))
	var created apiClient
	if rec.Code != http.StatusCreated || json.Unmarshal(rec.Body.Bytes(), &created) != nil {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var id, uid int64
	if err := db.QueryRow("SELECT c.id, u.id FROM clients c JOIN users u ON u.id=c.user_id WHERE u.email='new@example.test'").Scan(&id, &uid); err != nil {
		t.Fatal(err)
	}
	if id == uid || created.ID != id || created.UserID != uid {
		t.Fatalf("create returned %s, want client %d and user %d", rec.Body.String(), id, uid)
	}
}

// A staff self-client (ensureAdminClient) must not let client management
// re-email or delete the staff login behind it. Ordinary clients still work.
func TestAPIClientMutationsSkipStaffLogins(t *testing.T) {
	db := mtlsTLSEditDB(t) // user 1 / client 1 is an ordinary client
	for _, s := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (9, 'owner@example.test', 'x', 'super_admin')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (9, 9, 'admin (self)')`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	h := &APIHandlers{DB: func() *sql.DB { return db }, Logger: discardLoggerWP3()}
	call := func(fn http.HandlerFunc, method, id, body string) int {
		req := httptest.NewRequest(method, "/api/v1/clients/"+id, strings.NewReader(body))
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", id)
		ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
		ctx = middleware.ContextWithAPICaller(ctx, &middleware.APICaller{UserID: 5, Role: "admin"})
		rec := httptest.NewRecorder()
		fn(rec, req.WithContext(ctx))
		return rec.Code
	}
	email := func(uid int) string {
		var e string
		_ = db.QueryRow("SELECT email FROM users WHERE id = ?", uid).Scan(&e)
		return e
	}

	if got := call(h.ClientUpdate, http.MethodPatch, "9", `{"email":"attacker@example.test"}`); got != http.StatusForbidden {
		t.Errorf("staff update: %d, want 403", got)
	}
	if email(9) != "owner@example.test" {
		t.Error("staff login email was changed")
	}
	if got := call(h.ClientDelete, http.MethodDelete, "9", ""); got != http.StatusForbidden {
		t.Errorf("staff delete: %d, want 403", got)
	}
	if email(9) == "" {
		t.Error("staff login was deleted")
	}

	packageExec(t, db, "UPDATE users SET email_verified = 1 WHERE id = 1")
	packageExec(t, db, "INSERT INTO email_verifications (user_id, email, token_hash, expires_at) VALUES (1, 'old@example.test', 'old', '2099-01-01')")
	if got := call(h.ClientUpdate, http.MethodPatch, "1", `{"email":"new@example.test"}`); got != http.StatusOK {
		t.Errorf("client update: %d, want 200", got)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE id = 1 AND email_verified = 0") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM email_verifications WHERE user_id = 1") != 0 {
		t.Fatal("email change retained verification")
	}
	if email(1) != "new@example.test" {
		t.Error("client email not updated")
	}
}
