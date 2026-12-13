package handlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func TestClientDeletionProtectsAdministrativeLogins(t *testing.T) {
	for _, surface := range []string{"panel", "api"} {
		t.Run(surface, func(t *testing.T) {
			db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "clients.db")+"?_pragma=foreign_keys(1)")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			for _, q := range []string{
				`INSERT INTO users (id, email, password_hash, role) VALUES
					(3, 'admin@example.test', '', 'admin'),
					(4, 'owner@example.test', '', 'super_admin'),
					(5, 'client@example.test', '', 'client')`,
				`INSERT INTO clients (id, user_id) VALUES (40, 4), (50, 5)`,
			} {
				if _, err := db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}

			admin := limitedAdminHandlers(db)
			api := &APIHandlers{DB: admin.DB, Logger: admin.Logger, AdminScope: admin.AdminScope}
			router := chi.NewRouter()
			router.Post("/admin/clients/{id}/delete", admin.ClientsDelete)
			router.Delete("/api/v1/clients/{id}", api.ClientDelete)
			for _, target := range []struct {
				clientID, userID int
				protected        bool
			}{
				{40, 4, true}, // The only active super administrator.
				{50, 5, false},
			} {
				w := httptest.NewRecorder()
				id := strconv.Itoa(target.clientID)
				switch surface {
				case "panel":
					r := httptest.NewRequest(http.MethodPost, "/admin/clients/"+id+"/delete", nil)
					r = r.WithContext(middleware.ContextWithSession(r.Context(), platformSess))
					router.ServeHTTP(w, r)
					want := "/admin/clients?flash=Client+deleted"
					if target.protected {
						want = "/admin/clients?err=only+client+logins+can+be+deleted+here"
					}
					if w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
						t.Errorf("client %d: status %d, location %q; want 303 to %q", target.clientID, w.Code, w.Header().Get("Location"), want)
					}
				case "api":
					r := httptest.NewRequest(http.MethodDelete, "/api/v1/clients/"+id, nil)
					r = r.WithContext(middleware.ContextWithAPICaller(r.Context(), &middleware.APICaller{UserID: 3, Role: "admin"}))
					router.ServeHTTP(w, r)
					want := http.StatusOK
					if target.protected {
						want = http.StatusForbidden
					}
					if w.Code != want {
						t.Errorf("client %d: status %d; want %d", target.clientID, w.Code, want)
					}
				}

				var users, clients int
				err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM users WHERE id = ?),
					(SELECT COUNT(*) FROM clients WHERE id = ?)`, target.userID, target.clientID).Scan(&users, &clients)
				if err != nil {
					t.Fatal(err)
				}
				want := 0
				if target.protected {
					want = 1
				}
				if users != want || clients != want {
					t.Errorf("client %d: found %d user and %d client rows; want %d of each", target.clientID, users, clients, want)
				}
			}
		})
	}
}
