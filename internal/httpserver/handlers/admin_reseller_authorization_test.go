package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func execResellerFixture(t *testing.T, db *sql.DB, statements ...string) {
	t.Helper()
	for _, stmt := range statements {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
}

func TestResellerProvisioningAuthorization(t *testing.T) {
	driver := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(driver) })

	for _, tc := range []struct {
		name, setup string
		session     *auth.Session
		owner       sql.NullInt64
		mayCreate   bool
		mayEditOwn  bool
	}{
		{"active with no existing clients", "DELETE FROM clients WHERE reseller_id=7", resellerSess, sql.NullInt64{Int64: 7, Valid: true}, true, true},
		{"suspended", "UPDATE resellers SET status='suspended' WHERE id=7", resellerSess, sql.NullInt64{}, false, false},
		{"missing reseller", "DELETE FROM resellers WHERE id=7", resellerSess, sql.NullInt64{}, false, false},
		{"unreadable scope", "DROP TABLE resellers", resellerSess, sql.NullInt64{}, false, false},
		{"membership changed", "UPDATE users SET reseller_id=9 WHERE id=2", resellerSess, sql.NullInt64{}, false, false},
		{"client scoped", "SELECT 1", restrictedSess, sql.NullInt64{}, false, false},
		{"platform", "SELECT 1", platformSess, sql.NullInt64{}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openLimitedAdminDB(t)
			db.SetMaxOpenConns(1)
			execResellerFixture(t, db,
				`CREATE TABLE backend_servers (id INTEGER PRIMARY KEY, name TEXT, ip TEXT, external_ref TEXT, reseller_id INTEGER, notes TEXT)`,
				`INSERT INTO backend_servers (id, name, reseller_id) VALUES (1, 'own', 7), (2, 'other', 9)`,
				tc.setup,
			)
			h := limitedAdminHandlers(db)
			post := func(handler http.HandlerFunc, path, id, form string) *httptest.ResponseRecorder {
				t.Helper()
				w := httptest.NewRecorder()
				r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				route := chi.NewRouteContext()
				route.URLParams.Add("id", id)
				ctx := context.WithValue(r.Context(), chi.RouteCtxKey, route)
				handler(w, r.WithContext(middleware.ContextWithSession(ctx, tc.session)))
				return w
			}
			assertOwner := func(query string, want bool) {
				t.Helper()
				var owner sql.NullInt64
				err := db.QueryRow(query).Scan(&owner)
				if want {
					if err != nil || owner != tc.owner {
						t.Errorf("owner = %v (%v), want %v", owner, err, tc.owner)
					}
				} else if !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("expected no persisted record, got owner %v (%v)", owner, err)
				}
			}

			w := post(h.ClientsCreate, "/admin/clients", "", "display_name=Example&email=new@example.test&password=passwordpassword")
			if !tc.mayCreate && !strings.Contains(w.Header().Get("Location"), "forbidden") {
				t.Errorf("client provisioning should be denied, got %q", w.Header().Get("Location"))
			}
			assertOwner(`SELECT c.reseller_id FROM users u LEFT JOIN clients c ON c.user_id=u.id WHERE u.email='new@example.test' AND u.is_active=1`, tc.mayCreate)
			if tc.mayCreate {
				var n int
				err := db.QueryRow(`SELECT COUNT(*) FROM users u JOIN clients c ON c.user_id=u.id WHERE u.email='new@example.test' AND u.role='client'`).Scan(&n)
				if err != nil || n != 1 {
					t.Errorf("expected a linked client and client-role user, count %d (%v)", n, err)
				}
			}

			w = post(h.ServersCreate, "/admin/servers", "", "name=new-server&ip=192.0.2.10")
			if !tc.mayCreate && w.Code != http.StatusForbidden {
				t.Errorf("server create should be denied, got %d", w.Code)
			}
			assertOwner(`SELECT reseller_id FROM backend_servers WHERE name='new-server'`, tc.mayCreate)

			w = post(h.ServersUpdate, "/admin/servers/1/edit", "1", "name=renamed&ip=192.0.2.11")
			var name string
			if err := db.QueryRow("SELECT name FROM backend_servers WHERE id=1").Scan(&name); err != nil {
				t.Fatal(err)
			}
			if tc.mayEditOwn && name != "renamed" || !tc.mayEditOwn && (name != "own" || w.Code != http.StatusForbidden) {
				t.Errorf("server update status %d, name %q; allowed %v", w.Code, name, tc.mayEditOwn)
			}
			if tc.session == resellerSess {
				if w := post(h.ServersDelete, "/admin/servers/2/delete", "2", ""); w.Code != http.StatusForbidden {
					t.Errorf("foreign server delete should be denied, got %d", w.Code)
				}
			}
			w = post(h.ServersDelete, "/admin/servers/1/delete", "1", "")
			err := db.QueryRow("SELECT name FROM backend_servers WHERE id=1").Scan(&name)
			if tc.mayEditOwn && !errors.Is(err, sql.ErrNoRows) || !tc.mayEditOwn && (err != nil || w.Code != http.StatusForbidden) {
				t.Errorf("server delete status %d, select error %v; allowed %v", w.Code, err, tc.mayEditOwn)
			}
		})
	}
}

func TestSuspendedResellerCannotMintFreshSession(t *testing.T) {
	db := openLimitedAdminDB(t)
	ctx := context.Background()

	execResellerFixture(t, db, "UPDATE resellers SET status='suspended' WHERE id=7",
		"UPDATE users SET auth_epoch=4 WHERE id=2")
	h := epochTestHandlers(db)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	// Use the current epoch. With Sessions unset, reaching the mint fails the test.
	h.finalizeLoginAt(ctx, w, r, 2, 4, "password", "none")
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/auth/login?") {
		t.Fatalf("expected login denial, got %d %q", w.Code, w.Header().Get("Location"))
	}
	execResellerFixture(t, db, "UPDATE resellers SET status='active' WHERE id=7")
	if claims, err := loadSessionClaims(ctx, db, 2); err != nil || claims.ResellerID != 7 || claims.Epoch != 4 {
		t.Fatalf("active reseller claims: %+v (%v)", claims, err)
	}
}
