package handlers

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func TestPasswordReplacementRetiresResetLinks(t *testing.T) {
	db := openTestDBHandlers(t)
	defer db.Close()
	checkPasswordReplacementRetiresResetLinks(t, db)
}

func TestPasswordReplacementRetiresResetLinksSQLite(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	ctx := context.Background()
	db, err := store.Open(ctx, "sqlite3", filepath.Join(t.TempDir(), "reset.db"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatal(err)
	}
	checkPasswordReplacementRetiresResetLinks(t, db)
}

func checkPasswordReplacementRetiresResetLinks(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := context.Background()
	templates, err := view.LoadAuthTemplates()
	if err != nil {
		t.Fatal(err)
	}
	h := epochTestHandlers(db)
	h.Templates = templates
	admin := &AdminHandlers{DB: h.DB, Logger: h.Logger}

	post := func(path string, form url.Values) *http.Request {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return r
	}
	reset := func(token, password string) int {
		w := httptest.NewRecorder()
		h.ResetSubmit(w, post("/auth/reset", url.Values{
			"token": {token}, "password": {password}, "password_confirm": {password},
		}))
		return w.Code
	}
	issue := func(t *testing.T, userID int64) string {
		t.Helper()
		token, err := auth.CreateResetToken(ctx, db, userID, "")
		if err != nil {
			t.Fatal(err)
		}
		return token
	}

	t.Run("concurrent resets with distinct proofs", func(t *testing.T) {
		id, _, cleanup := insertEpochTestUser(t, db, "admin")
		defer cleanup()
		tokens := []string{issue(t, id), issue(t, id)}
		start := make(chan struct{})
		results := make(chan int, len(tokens))
		for _, token := range tokens {
			go func() {
				<-start
				results <- reset(token, "new user password")
			}()
		}
		close(start)
		counts := map[int]int{}
		for range tokens {
			counts[<-results]++
		}
		if counts[http.StatusSeeOther] != 1 || counts[http.StatusBadRequest] != 1 {
			t.Fatalf("want one successful reset and one invalid link, got %v", counts)
		}
	})

	t.Run("administrator replacement", func(t *testing.T) {
		id, email, cleanup := insertEpochTestUser(t, db, "admin")
		defer cleanup()
		old := issue(t, id)
		r := post(fmt.Sprintf("/admin/users/%d/edit", id), url.Values{
			"full_name": {"Reset test"}, "email": {email}, "role": {"admin"},
			"is_active": {"1"}, "password": {"new admin password"},
		})
		route := chi.NewRouteContext()
		route.URLParams.Add("id", fmt.Sprint(id))
		ctx := context.WithValue(r.Context(), chi.RouteCtxKey, route)
		ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: id, Role: "admin"})
		admin.UsersUpdate(httptest.NewRecorder(), r.WithContext(ctx))
		var hash string
		if err := db.QueryRow("SELECT password_hash FROM users WHERE id = ?", id).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		if err := auth.VerifyPassword(hash, "new admin password"); err != nil {
			t.Fatalf("admin replacement did not persist: %v", err)
		}
		if status := reset(old, "another test password"); status != http.StatusBadRequest {
			t.Fatalf("old link returned %d, want 400", status)
		}
		if status := reset(issue(t, id), "another test password"); status != http.StatusSeeOther {
			t.Fatalf("fresh link returned %d, want 303", status)
		}
	})
}
