package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func TestAdminInventoryVisibility(t *testing.T) {
	db := openLimitedAdminDB(t)
	for _, query := range []string{
		`ALTER TABLE clients ADD COLUMN status_slug TEXT`,
		`ALTER TABLE clients ADD COLUMN status_show_traffic INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE plans RENAME TO fixture_plans`,
		`CREATE TABLE plans (
			id INTEGER PRIMARY KEY, name TEXT, reseller_id INTEGER, kind TEXT DEFAULT 'restricted',
			max_domains INTEGER DEFAULT 10, max_ports INTEGER DEFAULT 10, ssl_enabled INTEGER DEFAULT 0,
			path_routing_enabled INTEGER DEFAULT 0, websocket_enabled INTEGER DEFAULT 0, wildcard_enabled INTEGER DEFAULT 0,
			external_proxy_enabled INTEGER DEFAULT 0, allow_egress_ip INTEGER DEFAULT 0, rate_limit_rpm INTEGER,
			wg_key_rotation_days INTEGER, node_group_id INTEGER DEFAULT 1
		)`,
		`INSERT INTO plans (id, name, reseller_id) SELECT id, name, reseller_id FROM fixture_plans`,
		`CREATE TABLE node_groups (id INTEGER PRIMARY KEY, name TEXT)`,
		`INSERT INTO node_groups VALUES (1, 'test-group')`,
		`ALTER TABLE resellers ADD COLUMN name TEXT`,
		`INSERT INTO users (id, email, role) VALUES (700, 'tenant@x', 'client'), (800, 'direct@x', 'client')`,
		`INSERT INTO clients (id, user_id) VALUES (80, 800)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (1, 80)`,
		`CREATE TABLE backend_servers (id INTEGER PRIMARY KEY, name TEXT, ip TEXT, external_ref TEXT, notes TEXT, reseller_id INTEGER)`,
		`INSERT INTO backend_servers VALUES
			(1, 'global-backend', '192.0.2.1', '', '', NULL),
			(7, 'own-backend', '192.0.2.7', '', '', 7),
			(9, 'foreign-backend', '192.0.2.9', '', '', 9)`,
	} {
		if _, err := db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	h := limitedAdminHandlers(db)
	tpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	h.Templates = tpls

	r := chi.NewRouter()
	r.Get("/admin/plans", h.PlansList)
	r.Get("/admin/servers", h.ServersList)
	r.Get("/admin/clients/{id}", h.ClientsShowDetail)
	r.Get("/admin/services", h.ServicesList)

	for _, tc := range []struct {
		name, path string
		sess       *auth.Session
		status     int
		show, hide []string
	}{
		{"restricted plans", "/admin/plans", restrictedSess, 403, nil, []string{">foreign</td>"}},
		{"reseller plans", "/admin/plans", resellerSess, 200, []string{">global</td>", ">own</td>"}, []string{">foreign</td>"}},
		{"platform plans", "/admin/plans", platformSess, 200, []string{">global</td>", ">own</td>", ">foreign</td>"}, nil},
		{"restricted servers", "/admin/servers", restrictedSess, 403, nil, []string{"foreign-backend", "192.0.2.9"}},
		{"reseller servers", "/admin/servers", resellerSess, 200, []string{"global-backend", "own-backend"}, []string{"foreign-backend"}},
		{"platform servers", "/admin/servers", platformSess, 200, []string{"global-backend", "own-backend", "foreign-backend"}, nil},
		{"restricted client", "/admin/clients/70", restrictedSess, 200, []string{">global</option>", ">own</option>"}, []string{">foreign</option>"}},
		{"restricted direct client", "/admin/clients/80", restrictedSess, 200, []string{">global</option>"}, []string{">own</option>", ">foreign</option>"}},
		{"unassigned client", "/admin/clients/90", restrictedSess, 403, nil, nil},
		{"reseller client", "/admin/clients/70", resellerSess, 200, []string{">global</option>", ">own</option>"}, []string{">foreign</option>"}},
		{"platform client", "/admin/clients/70", platformSess, 200, []string{">global</option>", ">own</option>", ">foreign</option>"}, nil},
		{"restricted services", "/admin/services", restrictedSess, 200, []string{">global</option>", ">own</option>"}, []string{">foreign</option>", "global-backend", "own-backend", "foreign-backend"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req = req.WithContext(middleware.ContextWithSession(req.Context(), tc.sess))
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d", w.Code, tc.status)
			}
			for _, want := range tc.show {
				if !strings.Contains(w.Body.String(), want) {
					t.Errorf("expected %q in response", want)
				}
			}
			for _, unwanted := range tc.hide {
				if strings.Contains(w.Body.String(), unwanted) {
					t.Errorf("unexpected %q in response", unwanted)
				}
			}
		})
	}
}
