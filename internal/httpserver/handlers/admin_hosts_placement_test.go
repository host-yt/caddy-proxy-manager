package handlers

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

// placementTestHandlers seeds reseller 10 (package grants node group 1),
// reseller 20 (no package), a super_admin, a restricted admin and one node in
// each of groups 1 and 2.
func placementTestHandlers(t *testing.T) *AdminHandlers {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	for _, s := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, reseller_id INTEGER, role TEXT, is_restricted INTEGER DEFAULT 0)`,
		`CREATE TABLE resellers (id INTEGER PRIMARY KEY, status TEXT, reseller_plan_id INTEGER)`,
		`CREATE TABLE reseller_plan_node_groups (reseller_plan_id INTEGER, node_group_id INTEGER)`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, reseller_id INTEGER)`,
		`CREATE TABLE admin_client_scope (admin_user_id INTEGER, client_id INTEGER)`,
		`CREATE TABLE caddy_nodes (id INTEGER PRIMARY KEY, node_group_id INTEGER NOT NULL, name TEXT,
			public_ip TEXT, public_hostname TEXT, approved_at TEXT, is_enabled INTEGER)`,
		`INSERT INTO users (id, reseller_id, role, is_restricted) VALUES
			(1, 10, 'admin', 0), (2, 20, 'admin', 0), (3, NULL, 'super_admin', 0), (4, NULL, 'admin', 1)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (4, 1)`,
		`INSERT INTO resellers (id, status, reseller_plan_id) VALUES (10, 'active', 5), (20, 'active', NULL)`,
		`INSERT INTO reseller_plan_node_groups (reseller_plan_id, node_group_id) VALUES (5, 1)`,
		`INSERT INTO caddy_nodes VALUES (11, 1, 'granted', '192.0.2.1', 'granted.example.test', 'x', 1),
			(22, 2, 'ungranted', '192.0.2.2', 'ungranted.example.test', 'x', 1)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	return &AdminHandlers{
		DB:         func() *sql.DB { return db },
		AdminScope: adminscope.New(func() *sql.DB { return db }),
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

var (
	placementReseller   = &auth.Session{UserID: 1, Role: "admin", ResellerID: 10}
	placementNoPackage  = &auth.Session{UserID: 2, Role: "admin", ResellerID: 20}
	placementSuper      = &auth.Session{UserID: 3, Role: "super_admin"}
	placementRestricted = &auth.Session{UserID: 4, Role: "admin", Restricted: true}
)

// A reseller may only place routes/streams on node groups its package grants;
// a forged but valid group ID, or no package at all, is refused.
func TestCheckPlacementResellerGrants(t *testing.T) {
	h := placementTestHandlers(t)
	ctx := context.Background()

	if err := h.checkPlacement(ctx, placementReseller, 1); err != nil {
		t.Errorf("granted group refused: %v", err)
	}
	if err := h.checkPlacement(ctx, placementReseller, 2); !errors.Is(err, errPlacementNotGranted) {
		t.Errorf("ungranted group: want errPlacementNotGranted, got %v", err)
	}
	if err := h.checkPlacement(ctx, placementNoPackage, 1); !errors.Is(err, errPlacementNotGranted) {
		t.Errorf("no package: want errPlacementNotGranted, got %v", err)
	}
	if err := h.checkPlacement(ctx, placementSuper, 2); err != nil {
		t.Errorf("super_admin must place anywhere: %v", err)
	}
}

// The create form's DNS helper returns node addresses, so it must honour the
// same placement grants as the node pickers.
func TestHostsCheckDNSPlacementGrants(t *testing.T) {
	h := placementTestHandlers(t)
	for _, tc := range []struct {
		name, params string
		sess         *auth.Session
		status       int
	}{
		{"granted group", "group_id=1", placementReseller, http.StatusOK},
		{"granted node", "node_id=11", placementReseller, http.StatusOK},
		{"ungranted group", "group_id=2", placementReseller, http.StatusNotFound},
		{"ungranted node", "node_id=22", placementReseller, http.StatusNotFound},
		{"ungranted group with granted node", "group_id=2&node_id=11", placementReseller, http.StatusNotFound},
		{"no package", "group_id=1", placementNoPackage, http.StatusNotFound},
		{"platform admin any node", "node_id=22", placementSuper, http.StatusOK},
		{"restricted admin, like host create", "group_id=1", placementRestricted, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/admin/hosts/check-dns?domain=x.invalid&"+tc.params, nil)
			req = req.WithContext(middleware.ContextWithSession(req.Context(), tc.sess))
			rec := httptest.NewRecorder()
			h.HostsCheckDNS(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			if tc.status != http.StatusOK && strings.Contains(rec.Body.String(), "192.0.2.") {
				t.Errorf("refused response leaks node metadata: %s", rec.Body)
			}
		})
	}
}
