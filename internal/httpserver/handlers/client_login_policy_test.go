package handlers

import (
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestClientLoginMutationsRequireClientRole(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	for _, query := range []string{
		"PRAGMA foreign_keys = ON",
		`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, full_name TEXT, role TEXT,
			is_active INTEGER DEFAULT 1, auth_epoch INTEGER DEFAULT 0, reseller_id INTEGER, is_restricted INTEGER DEFAULT 0)`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
			display_name TEXT, external_ref TEXT, reseller_id INTEGER)`,
		`CREATE TABLE admin_client_scope (admin_user_id INTEGER, client_id INTEGER)`,
		`CREATE TABLE audit_log (user_id INTEGER, actor_type TEXT, action TEXT, entity TEXT,
			entity_id TEXT, ip TEXT, user_agent TEXT, meta TEXT)`,
		`INSERT INTO users (id, email, full_name, role) VALUES
			(1, 'admin@example.test', 'Admin', 'admin'),
			(2, 'owner@example.test', 'Owner', 'super_admin'),
			(3, 'client@example.test', 'Client', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (12, 2, 'admin (self)'), (13, 3, 'Client')`,
	} {
		if _, err := db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	dbf := func() *sql.DB { return db }
	scope := adminscope.New(dbf)
	api := &APIHandlers{DB: dbf, Logger: slog.Default(), AdminScope: scope}
	panel := &AdminHandlers{DB: dbf, Logger: slog.Default(), AdminScope: scope}
	router := chi.NewRouter()
	router.Patch("/api/clients/{id}", api.ClientUpdate)
	router.Delete("/api/clients/{id}", api.ClientDelete)
	router.Post("/admin/clients/{id}/edit", panel.ClientsUpdate)
	router.Post("/admin/clients/{id}/delete", panel.ClientsDelete)
	router.Post("/admin/clients/bulk", panel.ClientsBulk)
	call := func(role, method, path, body string, want int) {
		t.Helper()
		var actorID int64 = 1
		if role == "super_admin" {
			actorID = 2
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ctx := middleware.ContextWithAPICaller(req.Context(), &middleware.APICaller{UserID: actorID, Role: role})
		ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: actorID, Role: role})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req.WithContext(ctx))
		if rec.Code != want {
			t.Fatalf("%s %s as %s: got %d, want %d (%s)", method, path, role, rec.Code, want, rec.Body)
		}
	}
	for _, role := range []string{"admin", "super_admin"} {
		call(role, "PATCH", "/api/clients/12", `{"email":"changed@example.test"}`, http.StatusForbidden)
		call(role, "PATCH", "/api/clients/12", `{"name":"Changed"}`, http.StatusForbidden)
		call(role, "DELETE", "/api/clients/12", "", http.StatusForbidden)
	}
	call("admin", "POST", "/admin/clients/12/edit", "display_name=Changed&email=changed@example.test", http.StatusForbidden)
	call("admin", "POST", "/admin/clients/12/delete", "", http.StatusForbidden)
	call("admin", "POST", "/admin/clients/bulk", "action=suspend&ids=12&ids=13", http.StatusSeeOther)
	call("admin", "PATCH", "/api/clients/12", `{"external_ref":"self-ref"}`, http.StatusOK)
	var email, name, ref string
	var active bool
	err = db.QueryRow(`SELECT u.email, u.full_name, u.is_active, c.external_ref
		FROM users u JOIN clients c ON c.user_id = u.id WHERE c.id = 12`).Scan(&email, &name, &active, &ref)
	if err != nil || email != "owner@example.test" || name != "Owner" || !active || ref != "self-ref" {
		t.Fatalf("owner login or allowed metadata changed unexpectedly: %q %q %t %q, %v", email, name, active, ref, err)
	}
	if err := db.QueryRow("SELECT is_active FROM users WHERE id = 3").Scan(&active); err != nil || active {
		t.Fatalf("client should be suspended: active=%t, err=%v", active, err)
	}
	call("admin", "PATCH", "/api/clients/13", `{"name":"Renamed"}`, http.StatusOK)
	if err := db.QueryRow("SELECT email, full_name FROM users WHERE id = 3").Scan(&email, &name); err != nil || email != "client@example.test" || name != "Renamed" {
		t.Fatalf("partial update did not preserve client email: %q %q, %v", email, name, err)
	}
	call("admin", "DELETE", "/api/clients/13", "", http.StatusOK)
	if err := db.QueryRow("SELECT id FROM clients WHERE id = 13").Scan(new(int64)); err != sql.ErrNoRows {
		t.Fatalf("client delete did not cascade: %v", err)
	}
}
