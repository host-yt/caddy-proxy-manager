package handlers

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestClientServiceEditChecksTunnelOwnership(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, stmt := range []string{
		`UPDATE plans SET kind = 'npm' WHERE id = 1`,
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'other@example.test', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 2, 'other')`,
		`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip, status) VALUES
		    (1, 1, 'own', '100.96.0.2', 'active'), (2, 1, 'other', '100.96.0.3', 'active')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	h := &ClientHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default()}
	for _, tc := range []struct {
		name, submitted, wantStored string
		denied                      bool
	}{
		{"foreign peer", "100.96.0.3", "10.9.9.9", true},
		{"mapped address", "::ffff:100.96.0.3", "10.9.9.9", true},
		{"own peer", "100.96.0.2", "100.96.0.2", false},
		{"private backend", "10.9.9.8", "10.9.9.8", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{"backend_ip": {tc.submitted}, "port_start": {"1"}, "port_end": {"65535"}}
			req := httptest.NewRequest(http.MethodPost, "/app/services/1/edit", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			route := chi.NewRouteContext()
			route.URLParams.Add("id", "1")
			ctx := context.WithValue(req.Context(), chi.RouteCtxKey, route)
			ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: 1, Role: "client"})
			rec := httptest.NewRecorder()
			h.ServiceEdit(rec, req.WithContext(ctx))
			location, err := url.Parse(rec.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			wantMessage := "Service updated"
			gotMessage := location.Query().Get("flash")
			if tc.denied {
				wantMessage = "backend IP not allowed"
				gotMessage = location.Query().Get("err")
			}
			if rec.Code != http.StatusSeeOther || gotMessage != wantMessage {
				t.Fatalf("status = %d, location = %s", rec.Code, location)
			}
			var backend string
			var first, last int
			if err := db.QueryRow(`SELECT backend_ip, allowed_port_start, allowed_port_end FROM services WHERE id = 1`).Scan(&backend, &first, &last); err != nil {
				t.Fatal(err)
			}
			if backend != tc.wantStored || first != 10000 || last != 20000 {
				t.Fatalf("stored backend/ports = %s %d–%d, want %s 10000–20000", backend, first, last, tc.wantStored)
			}
		})
	}
}
