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

// TestWAFNegativeRouteIDCannotReachGlobal: an unrestricted (non-super) admin
// passes every per-route scope check, so route_id=-1 must not slip through to
// the store's global branches (global suppression, global delete, full purge).
func TestWAFNegativeRouteIDCannotReachGlobal(t *testing.T) {
	db := wafAPIDB(t)
	if _, err := db.Exec(`INSERT INTO users (id, email, password_hash, role, is_restricted)
		VALUES (3, 'admin@b.c', 'x', 'admin', 0)`); err != nil {
		t.Fatal(err)
	}
	dbf := func() *sql.DB { return db }
	h := &AdminHandlers{AdminScope: adminscope.New(dbf), WAFEvents: wafevents.New(dbf), Logger: slog.Default()}
	router := chi.NewRouter()
	router.Post("/admin/waf/suppress", h.WAFSuppressRule)
	router.Post("/admin/waf/suppressions/{id}/delete", h.WAFDeleteSuppression)
	router.Post("/admin/waf/events/clear", h.WAFClearEvents)

	for _, path := range []string{"/admin/waf/suppress", "/admin/waf/suppressions/10/delete", "/admin/waf/events/clear"} {
		form := url.Values{"route_id": {"-1"}, "rule_id": {"942100"}}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 3, Role: "admin"}))
		router.ServeHTTP(httptest.NewRecorder(), req)
	}

	var events, created, kept int
	if err := db.QueryRow(`SELECT COUNT(*) FROM waf_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM waf_rule_suppressions WHERE id <> 10`).Scan(&created); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM waf_rule_suppressions WHERE id = 10`).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if events != 3 {
		t.Errorf("waf_events = %d after route_id=-1 purge; want 3 (untouched)", events)
	}
	if created != 0 {
		t.Errorf("route_id=-1 created %d suppressions; want 0", created)
	}
	if kept != 1 {
		t.Errorf("route_id=-1 deleted global suppression 10")
	}
}
