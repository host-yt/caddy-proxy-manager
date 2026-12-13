package handlers

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

// Reseller ownership decides a reseller-bound account's scope, so the client
// scope editor must refuse it instead of saving a restriction that never applies.
func TestUsersScopeUpdateRejectsResellerBoundAccount(t *testing.T) {
	db := openLimitedAdminDB(t)
	h := limitedAdminHandlers(db)
	router := chi.NewRouter()
	router.Post("/admin/users/{id}/scope", h.UsersScopeUpdate)

	r := httptest.NewRequest("POST", "/admin/users/2/scope", strings.NewReader("is_restricted=1&client_ids=70"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(middleware.ContextWithSession(r.Context(), &auth.Session{UserID: 99, Role: "super_admin"}))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)

	if loc := w.Header().Get("Location"); !strings.Contains(loc, "err=") {
		t.Errorf("want error redirect, got %d %q", w.Code, loc)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM admin_client_scope WHERE admin_user_id = 2`).Scan(&n); err != nil || n != 0 {
		t.Errorf("scope rows saved for a reseller-bound account (n=%d, err=%v)", n, err)
	}
}
