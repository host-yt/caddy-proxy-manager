package handlers

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// A staff self-client (created by host/tunnel self-provisioning) links to an
// admin or super_admin login. Client management - panel edit/delete/bulk and
// the v1 API - must never change or delete that login; only user management
// (with its role and last-super_admin guards) may.
func TestClientManagementLeavesStaffLoginsAlone(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db := openLimitedAdminDB(t)
	for _, q := range []string{
		`CREATE TABLE services (id INTEGER PRIMARY KEY, client_id INTEGER)`,
		`CREATE TABLE email_verifications (user_id INTEGER)`,
		`CREATE TABLE password_resets (user_id INTEGER, used_at DATETIME)`,
		`INSERT INTO password_resets (user_id) VALUES (4), (5)`,
		`CREATE TABLE idempotency_keys (user_id INTEGER)`,
		`CREATE TABLE customer_wg_peer (client_id INTEGER, node_id INTEGER, assigned_ip TEXT)`,
		`INSERT INTO users (id, email, role, full_name) VALUES (4, 'owner@x', 'super_admin', 'Owner')`,
		`INSERT INTO users (id, email, role, full_name) VALUES (5, 'cust@x', 'client', 'Cust')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (40, 4, 'admin (self)'), (50, 5, 'Cust')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	h := limitedAdminHandlers(db)
	h.Routes = &routes.Service{DB: db, Logger: h.Logger}
	api := &APIHandlers{DB: h.DB, Logger: h.Logger, AdminScope: h.AdminScope, Routes: h.Routes}
	router := chi.NewRouter()
	router.Post("/admin/clients/{id}/edit", h.ClientsUpdate)
	router.Post("/admin/clients/{id}/delete", h.ClientsDelete)
	router.Post("/admin/clients/bulk", h.ClientsBulk)
	router.Patch("/api/v1/clients/{id}", api.ClientUpdate)
	router.Delete("/api/v1/clients/{id}", api.ClientDelete)

	do := func(method, path, body string, form bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if form {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r = r.WithContext(middleware.ContextWithSession(r.Context(), platformSess))
		} else {
			r = r.WithContext(middleware.ContextWithAPICaller(r.Context(), &middleware.APICaller{UserID: 3, Role: "admin"}))
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	owner := func() (email string, active int) {
		t.Helper()
		if err := db.QueryRow(`SELECT email, is_active FROM users WHERE id = 4`).Scan(&email, &active); err != nil {
			t.Fatalf("super_admin login gone: %v", err)
		}
		return
	}

	edit := url.Values{"display_name": {"renamed"}, "email": {"attacker@x"}}.Encode()
	do("POST", "/admin/clients/40/edit", edit, true)
	do("PATCH", "/api/v1/clients/40", `{"email":"attacker@x"}`, false)
	if email, _ := owner(); email != "owner@x" {
		t.Errorf("client edit changed a super_admin login email to %q", email)
	}
	// Metadata-only edit of the self-client still works.
	do("POST", "/admin/clients/40/edit", url.Values{"display_name": {"renamed"}, "email": {"owner@x"}}.Encode(), true)
	var dn string
	_ = db.QueryRow(`SELECT display_name FROM clients WHERE id = 40`).Scan(&dn)
	if dn != "renamed" {
		t.Errorf("self-client metadata edit lost: display_name=%q", dn)
	}

	do("POST", "/admin/clients/bulk", url.Values{"action": {"suspend"}, "ids": {"40"}}.Encode(), true)
	if _, active := owner(); active != 1 {
		t.Error("client bulk suspend deactivated a super_admin login")
	}
	do("POST", "/admin/clients/40/delete", "", true)
	do("DELETE", "/api/v1/clients/40", "", false)
	owner()

	// Customer logins are still fully managed here.
	do("POST", "/admin/clients/50/edit", url.Values{"display_name": {"C"}, "email": {"new@x"}}.Encode(), true)
	var email string
	_ = db.QueryRow(`SELECT email FROM users WHERE id = 5`).Scan(&email)
	if email != "new@x" {
		t.Errorf("customer email edit not applied: %q", email)
	}
	var pending, uid int
	if err := db.QueryRow(`SELECT COUNT(*), MIN(user_id) FROM password_resets WHERE used_at IS NULL`).Scan(&pending, &uid); err != nil || pending != 1 || uid != 4 {
		t.Errorf("expected only the staff reset link to remain active, got count=%d user=%d err=%v", pending, uid, err)
	}
	if w := do("DELETE", "/api/v1/clients/50", "", false); w.Code != http.StatusOK || bytes.Contains(w.Body.Bytes(), []byte("staff")) {
		t.Errorf("customer delete: %d %s", w.Code, w.Body.String())
	}
}

func TestAPIClientDeleteCommitsRouteCleanupAndTunnelHoldTogether(t *testing.T) {
	db := mtlsTLSEditDB(t) // client 1 owns service 1 and route 7 on node 1
	for _, q := range []string{
		`PRAGMA foreign_keys=ON`,
		`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip)
		 VALUES (1, 1, 'peer', '100.96.0.2')`,
		`CREATE TRIGGER reject_hold BEFORE INSERT ON customer_wg_ip_hold
		 BEGIN SELECT RAISE(ABORT, 'hold failed'); END`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	h := pushQueueHandlers(db)
	api := &APIHandlers{DB: h.DB, Logger: h.Logger, Routes: h.Routes}
	router := chi.NewRouter()
	router.Delete("/api/v1/clients/{id}", api.ClientDelete)
	remove := func() int {
		r := httptest.NewRequest(http.MethodDelete, "/api/v1/clients/1", nil)
		ctx := middleware.ContextWithAPICaller(r.Context(), &middleware.APICaller{UserID: 3, Role: "admin"})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r.WithContext(ctx))
		return w.Code
	}

	if got := remove(); got != http.StatusInternalServerError {
		t.Fatalf("delete with rejected hold returned %d", got)
	}
	var nodeID int64
	var ip string
	if err := db.QueryRow(userTunnelPeers, 1).Scan(&nodeID, &ip); err != nil || nodeID != 1 || ip != "100.96.0.2" {
		t.Fatalf("login lost its peer after failed hold: node=%d ip=%q err=%v", nodeID, ip, err)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM services WHERE id=1") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM routes WHERE id=7") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM caddy_nodes WHERE id=1 AND current_routes=1") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM node_push_pending") != 0 {
		t.Fatal("failed hold left a partial client deletion")
	}
	if _, err := db.Exec("DROP TRIGGER reject_hold"); err != nil {
		t.Fatal(err)
	}
	if got := remove(); got != http.StatusOK {
		t.Fatalf("retry returned %d", got)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE id=1") != 0 ||
		countRows(t, db, "SELECT COUNT(*) FROM services WHERE id=1") != 0 ||
		countRows(t, db, "SELECT COUNT(*) FROM routes WHERE id=7") != 0 ||
		countRows(t, db, "SELECT COUNT(*) FROM caddy_nodes WHERE id=1 AND current_routes=0") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM customer_wg_peer WHERE client_id=1") != 0 ||
		countRows(t, db, `SELECT COUNT(*) FROM customer_wg_ip_hold h JOIN node_push_pending p ON p.node_id=h.node_id
		 WHERE h.node_id=1 AND h.assigned_ip='100.96.0.2' AND h.release_seq>p.pushed_seq AND h.release_seq<=p.seq`) != 1 {
		t.Fatal("expected route slot released and tunnel address held until the node push")
	}
}
