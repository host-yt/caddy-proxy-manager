package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

// The status chips on /admin/hosts must count only routes the caller may see,
// whatever search or page filter is applied to the list itself.
func TestHostsList_StatusCountsRespectClientScope(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, stmt := range []string{
		`INSERT INTO resellers (id, name, slug) VALUES (7, 'Own reseller', 'own')`,
		`UPDATE clients SET reseller_id = 7 WHERE id = 1`,
		`INSERT INTO users (id, email, password_hash, role, is_restricted, reseller_id) VALUES
		   (2, 'restricted@example.test', 'x', 'admin', 1, NULL),
		   (3, 'reseller@example.test', 'x', 'admin', 0, 7),
		   (4, 'unassigned@example.test', 'x', 'admin', 1, NULL),
		   (5, 'foreign@example.test', 'x', 'client', 0, NULL)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (2, 1)`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 5, 'Foreign')`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		   VALUES (2, 2, 'foreign', '10.9.9.10', 10000, 20000, 1, 1)`,
		`INSERT INTO routes (service_id, caddy_node_id, domain, upstream_port, status) VALUES
		   (2, 1, 'foreign-active.example.test', 10001, 'active'),
		   (2, 1, 'foreign-failed.example.test', 10002, 'failed'),
		   (1, 1, 'deleted.example.test', 10003, 'deleted')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("seed %q: %v", stmt, err)
		}
	}
	h := editFormHandlers(t, db)
	h.AdminScope = adminscope.New(h.DB)

	for _, tc := range []struct {
		name         string
		session      auth.Session
		want, absent []string
	}{
		{"restricted", auth.Session{UserID: 2, Role: "admin", Restricted: true},
			[]string{`>All <small>1</small>`, `>Active <small>1</small>`}, []string{`>Failed <small>`}},
		{"reseller", auth.Session{UserID: 3, Role: "admin", ResellerID: 7},
			[]string{`>All <small>1</small>`, `>Active <small>1</small>`}, []string{`>Failed <small>`}},
		{"unassigned", auth.Session{UserID: 4, Role: "admin", Restricted: true},
			nil, []string{`>All <small>`, `>Active <small>`, `>Failed <small>`}},
		{"platform", auth.Session{UserID: 6, Role: "super_admin"},
			[]string{`>All <small>3</small>`, `>Active <small>2</small>`, `>Failed <small>1</small>`}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/admin/hosts?q=no-match&status=disabled&page=9", nil)
			ctx := middleware.ContextWithSession(req.Context(), &tc.session)
			rec := httptest.NewRecorder()
			h.HostsList(rec, req.WithContext(ctx))

			body := rec.Body.String()
			if rec.Code != http.StatusOK || strings.Contains(body, "Could not load the hosts list") {
				t.Fatalf("hosts list failed: status %d", rec.Code)
			}
			for _, want := range tc.want {
				if !strings.Contains(body, want) {
					t.Errorf("missing status chip %q", want)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(body, absent) {
					t.Errorf("unexpected status chip %q", absent)
				}
			}
		})
	}
}

func TestHostsListBreaksTimestampTiesByID(t *testing.T) {
	db := mtlsTLSEditDB(t)
	packageExec(t, db, `INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, status)
		VALUES (8, 1, 1, 'newer.example', 10002, 'active')`)
	packageExec(t, db, "UPDATE routes SET updated_at='2025-01-01 00:00:00'")
	h := editFormHandlers(t, db)
	req := httptest.NewRequest(http.MethodGet, "/admin/hosts?view=flat", nil)
	ctx := middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 1, Role: "super_admin"})
	rec := httptest.NewRecorder()
	h.HostsList(rec, req.WithContext(ctx))
	body := rec.Body.String()
	newer, older := strings.Index(body, "newer.example"), strings.Index(body, "locked.example")
	if newer < 0 || older <= newer {
		t.Fatalf("expected higher ID first for equal timestamps, positions %d and %d", newer, older)
	}
}
