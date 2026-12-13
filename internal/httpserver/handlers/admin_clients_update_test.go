package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestClientsUpdateLoginRoleBoundary(t *testing.T) {
	for _, tc := range []struct {
		role      string
		wantEmail string
		wantName  string
	}{
		{role: "super_admin", wantEmail: "original@example.test", wantName: "Original"},
		{role: "client", wantEmail: "new@example.test", wantName: "New display name"},
	} {
		t.Run(tc.role, func(t *testing.T) {
			db := openLimitedAdminDB(t)
			const userID = 100
			if _, err := db.Exec("INSERT INTO users (id, role, email, full_name) VALUES (?, ?, 'original@example.test', 'Original')", userID, tc.role); err != nil {
				t.Fatal(err)
			}
			clientID, err := ensureSelfClient(context.Background(), db, userID, "original@example.test")
			if err != nil {
				t.Fatal(err)
			}

			router := chi.NewRouter()
			router.Post("/admin/clients/{id}/edit", limitedAdminHandlers(db).ClientsUpdate)
			form := url.Values{
				"display_name": {"New display name"},
				"email":        {" New@Example.Test "},
				"external_ref": {"order-123"},
			}
			req := httptest.NewRequest(http.MethodPost, "/admin/clients/"+strconv.FormatInt(clientID, 10)+"/edit", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req.WithContext(middleware.ContextWithSession(req.Context(), platformSess)))

			var email, fullName, displayName, externalRef string
			err = db.QueryRow(`SELECT u.email, u.full_name, c.display_name, c.external_ref
				FROM clients c JOIN users u ON u.id = c.user_id WHERE c.id = ?`, clientID).
				Scan(&email, &fullName, &displayName, &externalRef)
			if err != nil {
				t.Fatal(err)
			}
			if email != tc.wantEmail || fullName != tc.wantName {
				t.Errorf("linked login = (%q, %q), want (%q, %q)", email, fullName, tc.wantEmail, tc.wantName)
			}
			if displayName != "New display name" || externalRef != "order-123" {
				t.Errorf("client metadata was not saved: (%q, %q)", displayName, externalRef)
			}
		})
	}
}
