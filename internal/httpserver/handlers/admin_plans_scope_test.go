package handlers

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	_ "modernc.org/sqlite"
)

// openPlanScopeDB builds the schema planScope/planManageable/planAccessible read.
func openPlanScopeDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	for _, s := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, reseller_id INTEGER, is_restricted INTEGER DEFAULT 0, role TEXT DEFAULT 'admin')`,
		`CREATE TABLE admin_client_scope (admin_user_id INTEGER, client_id INTEGER)`,
		`CREATE TABLE plans (id INTEGER PRIMARY KEY, reseller_id INTEGER)`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, reseller_id INTEGER)`,
		`CREATE TABLE resellers (id INTEGER PRIMARY KEY, name TEXT, status TEXT)`,
		`INSERT INTO resellers (id, status) VALUES (7, 'active'), (9, 'suspended')`,
		`INSERT INTO users (id, reseller_id) VALUES (3, NULL)`, // bare platform admin
		`INSERT INTO plans (id, reseller_id) VALUES (1, NULL), (7, 7), (9, 9)`,
		`INSERT INTO clients (id, reseller_id) VALUES (70, 7), (90, 9), (100, NULL)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	return db
}

func TestPlanScopeResellerAdmin(t *testing.T) {
	db := openPlanScopeDB(t)
	h := &AdminHandlers{
		DB:         func() *sql.DB { return db },
		AdminScope: adminscope.New(func() *sql.DB { return db }),
		Logger:     slog.Default(),
	}
	ctx := context.Background()
	reseller := &auth.Session{UserID: 1, Role: "admin", ResellerID: 7}

	if rid, all, ok := h.planScope(ctx, reseller); !ok || all || rid != 7 {
		t.Fatalf("reseller planScope = (%d,%v,%v)", rid, all, ok)
	}
	// Manage only own reseller plan (7); not global (1) nor foreign (9).
	if !h.planManageable(ctx, reseller, 7) {
		t.Error("must manage own reseller plan 7")
	}
	if h.planManageable(ctx, reseller, 1) {
		t.Error("must NOT manage global plan 1")
	}
	if h.planManageable(ctx, reseller, 9) {
		t.Error("must NOT manage foreign reseller plan 9")
	}
	// Accessible for service creation: global (1) + own (7), not foreign (9).
	if !h.authorizePlanForClient(ctx, reseller, 70, 1) || !h.authorizePlanForClient(ctx, reseller, 70, 7) {
		t.Error("global and own plans must be accessible")
	}
	if h.authorizePlanForClient(ctx, reseller, 70, 9) {
		t.Error("foreign reseller plan must not be accessible")
	}
}

func TestPlanScopePlatformAdmin(t *testing.T) {
	db := openPlanScopeDB(t)
	h := &AdminHandlers{
		DB:         func() *sql.DB { return db },
		AdminScope: adminscope.New(func() *sql.DB { return db }),
		Logger:     slog.Default(),
	}
	ctx := context.Background()
	bare := &auth.Session{UserID: 3, Role: "admin"} // no reseller, no scope rows

	if rid, all, ok := h.planScope(ctx, bare); !ok || !all || rid != 0 {
		t.Fatalf("bare admin planScope = (%d,%v,%v), want (0,true,true)", rid, all, ok)
	}
	// Platform admin manages every plan incl. global and any reseller's.
	for _, id := range []int64{1, 7, 9} {
		if !h.planManageable(ctx, bare, id) {
			t.Errorf("platform admin must manage plan %d", id)
		}
	}
}

// A suspended reseller's users keep their session binding after a fresh login;
// none of the tenant-management scopes may honour it.
func TestScopesDenySuspendedReseller(t *testing.T) {
	db := openPlanScopeDB(t)
	h := &AdminHandlers{
		DB:         func() *sql.DB { return db },
		AdminScope: adminscope.New(func() *sql.DB { return db }),
		Logger:     slog.Default(),
	}
	ctx := context.Background()
	active := &auth.Session{UserID: 1, Role: "admin", ResellerID: 7}
	suspended := &auth.Session{UserID: 2, Role: "admin", ResellerID: 9}

	if _, _, ok := h.planScope(ctx, active); !ok {
		t.Fatal("active reseller must keep plan management")
	}
	if _, _, ok := h.planScope(ctx, suspended); ok {
		t.Error("suspended reseller: planScope granted")
	}
	if _, _, ok := h.serverScope(ctx, suspended); ok {
		t.Error("suspended reseller: serverScope granted")
	}
	if _, ok := h.selfProvisionScope(ctx, suspended); ok {
		t.Error("suspended reseller: selfProvisionScope granted")
	}
	if h.planManageable(ctx, suspended, 9) {
		t.Error("suspended reseller: own plan still manageable")
	}
}

// A denied scope must not fall through to the unfiltered listing: a restricted
// (client-scoped) admin sees global backend servers only.
func TestServersListDeniedScopeSeesGlobalOnly(t *testing.T) {
	db := openPlanScopeDB(t)
	for _, s := range []string{
		`CREATE TABLE backend_servers (id INTEGER PRIMARY KEY, name TEXT, ip TEXT, external_ref TEXT DEFAULT '',
		   reseller_id INTEGER, notes TEXT DEFAULT '')`,
		`INSERT INTO users (id, reseller_id, is_restricted) VALUES (4, NULL, 1)`,
		`INSERT INTO backend_servers (id, name, ip, reseller_id) VALUES
		   (1, 'global-box', '10.0.0.1', NULL), (2, 'tenant9-box', '10.0.0.9', 9)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	h := editFormHandlers(t, db)
	h.AdminScope = adminscope.New(func() *sql.DB { return db })
	restricted := &auth.Session{UserID: 4, Role: "admin"}
	req := httptest.NewRequest(http.MethodGet, "/admin/servers", nil)
	req = req.WithContext(middleware.ContextWithSession(req.Context(), restricted))
	rr := httptest.NewRecorder()
	h.ServersList(rr, req)
	body := rr.Body.String()
	if rr.Code != http.StatusOK || !strings.Contains(body, "global-box") {
		t.Fatalf("status %d, global row missing", rr.Code)
	}
	if strings.Contains(body, "tenant9-box") {
		t.Error("restricted admin sees another tenant's backend server")
	}
}
