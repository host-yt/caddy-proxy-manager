package handlers

import (
	"database/sql"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

// The services-page backend server dropdown must not fall back to every
// tenant's servers when the caller has no server scope (client-scoped admin,
// suspended reseller-admin): global servers only.
func TestServicesListServerOptionsNeverUnscoped(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "svc-servers.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`INSERT INTO resellers (id, name, slug, status) VALUES (7, 'r7', 'r7', 'suspended'), (9, 'r9', 'r9', 'active')`,
		`INSERT INTO users (id, email, password_hash, role, is_restricted, reseller_id) VALUES
		   (1, 'r@example.test', '', 'admin', 1, NULL), (2, 'rs@example.test', '', 'admin', 1, 7)`,
		`INSERT INTO backend_servers (id, name, ip, reseller_id) VALUES
		   (1, 'global-srv', '10.0.0.1', NULL), (2, 'own-srv', '10.0.0.2', 7), (3, 'foreign-srv', '10.0.0.3', 9)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	tpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	h := &AdminHandlers{DB: func() *sql.DB { return db }, AdminScope: adminscope.New(func() *sql.DB { return db }),
		Logger: limitedAdminHandlers(db).Logger, Templates: tpls}
	for name, sess := range map[string]*auth.Session{
		"restricted":         {UserID: 1, Role: "admin", Restricted: true},
		"suspended-reseller": {UserID: 2, Role: "admin", ResellerID: 7, Restricted: true},
	} {
		r := httptest.NewRequest("GET", "/admin/services", nil)
		r = r.WithContext(middleware.ContextWithSession(r.Context(), sess))
		w := httptest.NewRecorder()
		h.ServicesList(w, r)
		body := w.Body.String()
		if !strings.Contains(body, "global-srv") || strings.Contains(body, "foreign-srv") || strings.Contains(body, "own-srv") {
			t.Errorf("%s: want only global-srv offered (status %d)", name, w.Code)
		}
	}
}
