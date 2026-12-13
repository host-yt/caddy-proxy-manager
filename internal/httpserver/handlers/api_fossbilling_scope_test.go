package handlers

import (
	"context"
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"

	_ "modernc.org/sqlite"
)

// fbScopeDB: admin 2 is restricted and assigned client 10; service 5 belongs to
// client 10, service 6 to a different tenant (client 99).
func fbScopeDB(t *testing.T) *sql.DB {
	t.Helper()
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", "file::memory:?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, s := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, reseller_id INTEGER, is_restricted INTEGER DEFAULT 0, role TEXT DEFAULT 'admin')`,
		`CREATE TABLE admin_client_scope (admin_user_id INTEGER, client_id INTEGER)`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, reseller_id INTEGER)`,
		`CREATE TABLE services (id INTEGER PRIMARY KEY, client_id INTEGER)`,
		`CREATE TABLE routes (id INTEGER PRIMARY KEY, service_id INTEGER)`,
		`CREATE TABLE stream_routes (service_id INTEGER REFERENCES services(id) ON DELETE CASCADE, caddy_node_id INTEGER NOT NULL)`,
		`CREATE TABLE node_push_pending (node_id INTEGER PRIMARY KEY, seq INTEGER, pushed_seq INTEGER DEFAULT 0, requested_at DATETIME, next_attempt_at DATETIME)`,
		`INSERT INTO users (id, reseller_id, is_restricted) VALUES (1, NULL, 0), (2, NULL, 1)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (2, 10)`,
		`INSERT INTO clients (id, reseller_id) VALUES (10, NULL), (99, NULL)`,
		`INSERT INTO services (id, client_id) VALUES (5, 10), (6, 99)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	return db
}

// withChi attaches a chi route context so chi.URLParam works off-router.
func withChi(ctx context.Context, rctx *chi.Context) context.Context {
	return context.WithValue(ctx, chi.RouteCtxKey, rctx)
}

func stringReader(s string) io.Reader { return strings.NewReader(s) }

// TestFOSSBillingDeleteServiceScope: a restricted key may not delete another
// tenant's service, but may still delete its own.
func TestFOSSBillingDeleteServiceScope(t *testing.T) {
	db := fbScopeDB(t)
	h := &FOSSBillingHandlers{
		DB:         func() *sql.DB { return db },
		Routes:     &routes.Service{DB: db},
		AdminScope: adminscope.New(func() *sql.DB { return db }),
	}

	cases := []struct {
		name       string
		svcID      string
		caller     *middleware.APICaller
		wantStatus int
	}{
		{"restricted key foreign service denied", "6", &middleware.APICaller{UserID: 2, Role: "admin", Scopes: []string{"admin:write"}}, http.StatusForbidden},
		{"restricted key own service allowed", "5", &middleware.APICaller{UserID: 2, Role: "admin", Scopes: []string{"admin:write"}}, http.StatusOK},
		{"unrestricted key any service allowed", "6", &middleware.APICaller{UserID: 1, Role: "admin"}, http.StatusOK},
		{"missing service denied for restricted key", "1234", &middleware.APICaller{UserID: 2, Role: "admin"}, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodDelete, "/api/v1/provisioning/service/"+tc.svcID, nil)
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", tc.svcID)
			ctx := middleware.ContextWithAPICaller(req.Context(), tc.caller)
			req = req.WithContext(withChi(ctx, rctx))
			rw := httptest.NewRecorder()
			h.DeleteService(rw, req)
			if rw.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", rw.Code, tc.wantStatus, rw.Body.String())
			}
		})
	}
}

func TestFOSSBillingDeleteServiceQueuesStreamNodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail bool
	}{
		{name: "commit"},
		{name: "marker write fails", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := fbScopeDB(t)
			if _, err := db.Exec(`INSERT INTO stream_routes VALUES (5, 1), (5, 1), (5, 2), (6, 3)`); err != nil {
				t.Fatal(err)
			}
			if tc.fail {
				if _, err := db.Exec(`CREATE TRIGGER fail_node_2 BEFORE INSERT ON node_push_pending
					WHEN NEW.node_id = 2 BEGIN SELECT RAISE(ABORT, 'marker write failed'); END`); err != nil {
					t.Fatal(err)
				}
			}
			h := &FOSSBillingHandlers{
				DB:         func() *sql.DB { return db },
				Routes:     &routes.Service{DB: db, PushDebounceMs: 3_600_000},
				AdminScope: adminscope.New(func() *sql.DB { return db }),
			}
			req := httptest.NewRequest(http.MethodDelete, "/api/v1/provisioning/service/5", nil)
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", "5")
			ctx := middleware.ContextWithAPICaller(req.Context(), &middleware.APICaller{UserID: 1, Role: "admin"})
			rw := httptest.NewRecorder()
			h.DeleteService(rw, req.WithContext(withChi(ctx, rctx)))

			wantStatus, wantServices, wantStreams, wantMarkers := http.StatusOK, 0, 0, "1:1,2:1"
			if tc.fail {
				wantStatus, wantServices, wantStreams, wantMarkers = http.StatusInternalServerError, 1, 3, ""
			}
			if rw.Code != wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", rw.Code, wantStatus, rw.Body.String())
			}
			var services, streams int
			if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM services WHERE id = 5),
				(SELECT COUNT(*) FROM stream_routes WHERE service_id = 5)`).Scan(&services, &streams); err != nil {
				t.Fatal(err)
			}
			if services != wantServices || streams != wantStreams {
				t.Fatalf("service rows = %d, stream rows = %d; want %d, %d", services, streams, wantServices, wantStreams)
			}
			var markers string
			if err := db.QueryRow(`SELECT COALESCE(group_concat(node_id || ':' || seq ORDER BY node_id), '')
				FROM node_push_pending WHERE seq > pushed_seq`).Scan(&markers); err != nil {
				t.Fatal(err)
			}
			if markers != wantMarkers {
				t.Fatalf("pending rebuilds = %q, want %q", markers, wantMarkers)
			}
		})
	}
}

// TestFOSSBillingSuspendAndProvisionScope covers the other three entry points.
func TestFOSSBillingSuspendAndProvisionScope(t *testing.T) {
	db := fbScopeDB(t)
	h := &FOSSBillingHandlers{
		DB:         func() *sql.DB { return db },
		AdminScope: adminscope.New(func() *sql.DB { return db }),
	}
	restricted := &middleware.APICaller{UserID: 2, Role: "admin", Scopes: []string{"admin:write"}}

	// Suspend of a foreign service.
	req := httptest.NewRequest(http.MethodPut, "/api/v1/provisioning/service/6/suspend", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "6")
	req = req.WithContext(withChi(middleware.ContextWithAPICaller(req.Context(), restricted), rctx))
	rw := httptest.NewRecorder()
	h.SuspendService(rw, req)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("suspend foreign: status = %d, want 403", rw.Code)
	}

	// ProvisionService for a foreign client.
	body := `{"client_id":99,"name":"x","backend_ip":"203.0.113.5","plan_id":1,"port_start":1,"port_end":2}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/provisioning/service", stringReader(body))
	req = req.WithContext(middleware.ContextWithAPICaller(req.Context(), restricted))
	rw = httptest.NewRecorder()
	h.ProvisionService(rw, req)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("provision foreign client: status = %d, want 403 (body %s)", rw.Code, rw.Body.String())
	}

	// ProvisionClient creates a tenant - restricted keys must never reach it.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/provisioning/client", stringReader(`{"email":"a@b.c","name":"n"}`))
	req = req.WithContext(middleware.ContextWithAPICaller(req.Context(), restricted))
	rw = httptest.NewRecorder()
	h.ProvisionClient(rw, req)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("provision client: status = %d, want 403 (body %s)", rw.Code, rw.Body.String())
	}
}
