package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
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

func TestUsersListAndScopePreserveUndisplayedClients(t *testing.T) {
	_, db := registerTestHandlers(t, "users-scope.db")
	db.SetMaxOpenConns(1)
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, role, is_restricted)
		VALUES (1, 'staff@example.test', 'x', 'admin', 1)`)
	packageExec(t, db, `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n < 1001)
		INSERT INTO users (id, email, password_hash, role)
		SELECT n+1, printf('user%04d@example.test', n), 'x', 'client' FROM seq`)
	packageExec(t, db, `INSERT INTO clients (id, user_id, display_name) SELECT id-1, id, email FROM users WHERE role='client'`)
	packageExec(t, db, `INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (1,1001), (1,1)`)
	h := limitedAdminHandlers(db)
	var err error
	h.Templates, err = view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/admin/users", h.UsersList)
	router.Post("/admin/users/{id}/scope", h.UsersScopeUpdate)
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		sess := &auth.Session{UserID: 9999, Role: "super_admin"}
		router.ServeHTTP(w, r.WithContext(middleware.ContextWithSession(r.Context(), sess)))
		return w
	}
	list := func() *httptest.ResponseRecorder {
		return serve(httptest.NewRequest(http.MethodGet, "/admin/users?role=admin", nil))
	}
	w := list()
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "staff@example.test") ||
		!strings.Contains(body, `data-scope="1,1001"`) || !strings.Contains(body, `name="scope_loaded" value="1"`) {
		t.Fatalf("users or assignments missing, status %d", w.Code)
	}
	form := url.Values{"scope_loaded": {"1"}, "is_restricted": {"1"}, "client_ids": {"2"}}
	for _, m := range regexp.MustCompile(`name="visible_client_ids" value="([0-9]+)"`).FindAllStringSubmatch(body, -1) {
		form.Add("visible_client_ids", m[1])
	}
	if ids := form["visible_client_ids"]; len(ids) != 1000 || ids[999] != "1000" {
		t.Fatalf("unexpected visible clients: %d", len(ids))
	}
	packageExec(t, db, "UPDATE clients SET display_name = 'first' WHERE id = 1001")
	const path = "/admin/users/1/scope"
	if loc := serve(portalPost(path, form)).Header().Get("Location"); !strings.Contains(loc, "flash=") {
		t.Fatalf("scope save failed: %s", loc)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM admin_client_scope") != 2 ||
		countRows(t, db, "SELECT COUNT(*) FROM admin_client_scope WHERE admin_user_id=1 AND client_id IN (2,1001)") != 2 {
		t.Fatal("expected new selection and undisplayed assignment")
	}
	form.Del("scope_loaded")
	form.Del("client_ids")
	if loc := serve(portalPost(path, form)).Header().Get("Location"); !strings.Contains(loc, "err=") ||
		countRows(t, db, "SELECT COUNT(*) FROM admin_client_scope") != 2 {
		t.Fatal("incomplete scope form changed assignments")
	}
	packageExec(t, db, "ALTER TABLE clients RENAME TO unavailable_clients")
	if w := list(); w.Code != http.StatusInternalServerError {
		t.Fatalf("client list failure: %d", w.Code)
	}
	packageExec(t, db, "ALTER TABLE admin_client_scope RENAME TO unavailable_scope")
	if w := list(); w.Code != http.StatusInternalServerError {
		t.Fatalf("users query failure: %d", w.Code)
	}
}
