package handlers

import (
	"context"
	"database/sql"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

// Changing a client's login email bumps auth_epoch (voiding sessions and any
// verification link sent to the old address); an unchanged email does not.
func TestClientsUpdateEmailChangeBumpsEpoch(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "client-email.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (5, 'old@example.test', '', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (3, 5, 'c')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: limitedAdminHandlers(db).Logger}
	update := func(email string) {
		t.Helper()
		form := url.Values{"display_name": {"c"}, "email": {email}}
		r := httptest.NewRequest("POST", "/admin/clients/3", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", "3")
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc))
		h.ClientsUpdate(httptest.NewRecorder(), r)
	}
	epoch := func() (ep int64) {
		t.Helper()
		if err := db.QueryRow("SELECT auth_epoch FROM users WHERE id = 5").Scan(&ep); err != nil {
			t.Fatal(err)
		}
		return
	}
	update("old@example.test")
	if ep := epoch(); ep != 0 {
		t.Fatalf("epoch after same-email update = %d, want 0", ep)
	}
	update("new@example.test")
	if ep := epoch(); ep != 1 {
		t.Fatalf("epoch after email change = %d, want 1", ep)
	}
}
