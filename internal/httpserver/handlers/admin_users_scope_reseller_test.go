package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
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

func TestUsersScopeUpdateOnlyResetsVisibleAssignments(t *testing.T) {
	for _, size := range []int{1, scopeClientLimit} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			db := openLimitedAdminDB(t)
			packageExec(t, db, "INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (1, 90), (3, 70)")
			router := chi.NewRouter()
			router.Post("/admin/users/{id}/scope", limitedAdminHandlers(db).UsersScopeUpdate)

			// Uncheck client 70 in the last slot. Client 90 was off the page.
			form := url.Values{"scope_loaded": {"1"}, "is_restricted": {"1"}}
			for i := 1; i < size; i++ {
				form.Add("visible_client_ids", strconv.Itoa(1000+i))
			}
			form.Add("visible_client_ids", "70")
			r := httptest.NewRequest(http.MethodPost, "/admin/users/1/scope", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r = r.WithContext(middleware.ContextWithSession(r.Context(), &auth.Session{UserID: 99, Role: "super_admin"}))
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)

			if loc := w.Header().Get("Location"); w.Code != http.StatusSeeOther || !strings.Contains(loc, "flash=") {
				t.Fatalf("scope update returned %d %q", w.Code, loc)
			}
			if countRows(t, db, "SELECT COUNT(*) FROM admin_client_scope WHERE admin_user_id = 1 AND client_id = 70") != 0 ||
				countRows(t, db, "SELECT COUNT(*) FROM admin_client_scope WHERE admin_user_id = 1 AND client_id = 90") != 1 ||
				countRows(t, db, "SELECT COUNT(*) FROM admin_client_scope WHERE admin_user_id = 3 AND client_id = 70") != 1 {
				t.Fatal("expected only admin 1's assignment to client 70 to be removed")
			}
		})
	}
}

func TestUsersScopeUpdateRejectsPartialFormThroughCSRF(t *testing.T) {
	db := openLimitedAdminDB(t)
	router := chi.NewRouter()
	router.Use(middleware.VerifyCSRF)
	router.Post("/admin/users/{id}/scope", limitedAdminHandlers(db).UsersScopeUpdate)
	sess := &auth.Session{UserID: 99, Role: "super_admin", CSRFToken: "good-token"}

	// ParseForm retains the visible client but drops its malformed checked value.
	const prefix = "csrf_token=good-token&scope_loaded=1&is_restricted=1&visible_client_ids=70&client_ids="
	for _, tc := range []struct {
		value string
		want  int
	}{
		{"%ZZ", http.StatusBadRequest},
		{strings.Repeat("7", 8<<20), http.StatusRequestEntityTooLarge},
	} {
		r := httptest.NewRequest(http.MethodPost, "/admin/users/1/scope", strings.NewReader(prefix+tc.value))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r.WithContext(middleware.ContextWithSession(r.Context(), sess)))
		if w.Code != tc.want {
			t.Errorf("scope form: got %d, want %d", w.Code, tc.want)
		}
		if countRows(t, db, "SELECT COUNT(*) FROM admin_client_scope WHERE admin_user_id = 1 AND client_id = 70") != 1 {
			t.Fatal("invalid form removed the existing assignment")
		}
	}
}
