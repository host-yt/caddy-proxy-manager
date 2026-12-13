package handlers

import (
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/wafevents"
)

// TestWAFSuppressRule_ScopedAdminCannotCreateGlobal asserts that a scoped
// admin (non-super_admin with AdminScope wired) is rejected when they attempt
// to POST a global suppression (route_id omitted / 0).
func TestWAFSuppressRule_ScopedAdminCannotCreateGlobal(t *testing.T) {
	h := &AdminHandlers{
		WAFEvents:  wafevents.New(nil), // nil db - no DB calls expected
		AdminScope: &adminscope.Service{},
	}

	sess := &auth.Session{
		UserID: 7,
		Email:  "scoped@example.com",
		Role:   "admin", // not super_admin
	}

	form := url.Values{}
	form.Set("rule_id", "942100")
	form.Set("route_id", "0") // global - must be rejected for scoped admin
	form.Set("reason", "test")

	req := httptest.NewRequest(http.MethodPost, "/admin/waf/suppress", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(middleware.ContextWithSession(req.Context(), sess))

	rr := httptest.NewRecorder()
	h.WAFSuppressRule(rr, req)

	// Handler calls redirectWithFlash -> 303 with err= in location.
	if rr.Code != http.StatusSeeOther {
		t.Errorf("expected 303 SeeOther, got %d", rr.Code)
	}
	loc := rr.Header().Get("Location")
	if !strings.Contains(loc, "err=") {
		t.Errorf("expected err= in redirect location, got %q", loc)
	}
}

// TestWAFSuppressRule_SuperAdminCanCreateGlobal asserts that super_admin is
// not blocked by scope checks and reaches the store (nil db is a no-op).
func TestWAFSuppressRule_SuperAdminCanCreateGlobal(t *testing.T) {
	h := &AdminHandlers{
		WAFEvents:  wafevents.New(nil), // nil db -> SuppressRule returns (0, nil)
		AdminScope: &adminscope.Service{},
		// DB nil: audit.Write guard is inside the handler
	}

	sess := &auth.Session{
		UserID: 1,
		Email:  "super@example.com",
		Role:   "super_admin",
	}

	form := url.Values{}
	form.Set("rule_id", "942100")
	// No route_id = global suppression.
	form.Set("reason", "testing")

	req := httptest.NewRequest(http.MethodPost, "/admin/waf/suppress", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(middleware.ContextWithSession(req.Context(), sess))

	rr := httptest.NewRecorder()
	h.WAFSuppressRule(rr, req)

	// Must not be forbidden - authz passed (even if DB nil causes redirect).
	if rr.Code == http.StatusForbidden {
		t.Errorf("super_admin should not be forbidden; got 403")
	}
}

func TestWAFDeleteSuppressionRouteScope(t *testing.T) {
	db := wafAPIDB(t)
	for _, stmt := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (3, 'admin@b.c', 'x', 'admin')`,
		`INSERT INTO waf_rule_suppressions (id, rule_id, route_id, created_by) VALUES (11, '942100', 7, 3)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	dbf := func() *sql.DB { return db }
	h := &AdminHandlers{AdminScope: adminscope.New(dbf), WAFEvents: wafevents.New(dbf), Logger: slog.Default()}
	router := chi.NewRouter()
	router.Post("/admin/waf/suppressions/{id}/delete", h.WAFDeleteSuppression)
	for _, tt := range []struct {
		name, role, id, routeID string
		status                  int
		deleted                 bool
	}{
		{"route must be positive", "admin", "10", "-1", http.StatusForbidden, false},
		{"route required", "admin", "10", "", http.StatusForbidden, false},
		{"route must parse", "admin", "10", "bad", http.StatusForbidden, false},
		{"global row is outside a route", "admin", "10", "7", http.StatusSeeOther, false},
		{"other route does not match", "admin", "11", "8", http.StatusSeeOther, false},
		{"matching route can delete", "admin", "11", "7", http.StatusSeeOther, true},
		{"super admin can delete global row", "super_admin", "10", "", http.StatusSeeOther, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			form := url.Values{}
			if tt.routeID != "" {
				form.Set("route_id", tt.routeID)
			}
			req := httptest.NewRequest(http.MethodPost, "/admin/waf/suppressions/"+tt.id+"/delete", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 3, Role: tt.role}))
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != tt.status {
				t.Errorf("status = %d, want %d", rec.Code, tt.status)
			}
			var exists bool
			if err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM waf_rule_suppressions WHERE id = ?)", tt.id).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if exists == tt.deleted {
				t.Errorf("suppression exists = %t, want %t", exists, !tt.deleted)
			}
		})
	}
}
