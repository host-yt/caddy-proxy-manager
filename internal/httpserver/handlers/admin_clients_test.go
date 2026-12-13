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
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func TestClientDetailScopesAuditActivityToClientTarget(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, full_name TEXT, role TEXT, reseller_id INTEGER, is_restricted INTEGER)`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, user_id INTEGER, display_name TEXT, status_slug TEXT, status_show_traffic INTEGER)`,
		`CREATE TABLE admin_client_scope (admin_user_id INTEGER, client_id INTEGER)`,
		`CREATE TABLE audit_log (id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT, entity TEXT, entity_id TEXT, created_at TEXT)`,
		`INSERT INTO users VALUES
			(1, 'restricted@example.test', 'Restricted', 'admin', NULL, 1),
			(2, 'owner@example.test', 'Owner', 'admin', NULL, 0)`,
		`INSERT INTO clients VALUES (10, 2, 'Admin self', NULL, 0)`,
		`INSERT INTO admin_client_scope VALUES (1, 10)`,
		`INSERT INTO audit_log VALUES
			(1, 2, 'client.status_slug.generate', 'client', '10', '2026-07-15 08:04:01'),
			(2, 2, 'client.status_slug.revoke', 'client', '20', '2026-07-15 08:04:02')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	templates, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	h := &AdminHandlers{
		DB:         func() *sql.DB { return db },
		AdminScope: adminscope.New(func() *sql.DB { return db }),
		Templates:  templates,
		Logger:     slog.Default(),
	}
	router := chi.NewRouter()
	router.Get("/admin/clients/{id}", h.ClientsShowDetail)
	for _, tc := range []struct {
		name    string
		userID  int64
		wantOut bool
	}{
		{"restricted admin", 1, false},
		{"platform admin", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/admin/clients/10", nil)
			req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{Role: "admin", UserID: tc.userID}))
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body: %s", rec.Code, rec.Body)
			}
			body := rec.Body.String()
			if !strings.Contains(body, "client.status_slug.generate") || strings.Contains(body, "client.status_slug.revoke") != tc.wantOut {
				t.Fatal("client detail displayed the wrong audit activity")
			}
		})
	}
}
