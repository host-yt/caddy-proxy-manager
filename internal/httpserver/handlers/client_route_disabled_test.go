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
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestCustomerRouteRetriesRejectDisabledRoute(t *testing.T) {
	db := mtlsTLSEditDB(t)
	if _, err := db.Exec("UPDATE routes SET status='disabled' WHERE id=7"); err != nil {
		t.Fatal(err)
	}
	svc := &routes.Service{DB: db, Logger: slog.Default()}
	h := &APIHandlers{DB: func() *sql.DB { return db }, Routes: svc}
	for _, path := range []string{"verify-dns", "retry-ssl"} {
		t.Run(path, func(t *testing.T) {
			r := chi.NewRouter()
			r.Post("/api/v1/routes/{id}/verify-dns", h.RouteVerifyDNS)
			r.Post("/api/v1/routes/{id}/retry-ssl", h.RouteRetrySSL)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/routes/7/"+path, nil)
			ctx := middleware.ContextWithAPICaller(req.Context(), &middleware.APICaller{UserID: 1, Role: "client"})
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req.WithContext(ctx))
			if rec.Code != http.StatusConflict {
				t.Fatalf("retry returned %d, want 409: %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestClientRouteEditPreservesDisable(t *testing.T) {
	db := mtlsTLSEditDB(t)
	if _, err := db.Exec("UPDATE routes SET status='disabled' WHERE id=7"); err != nil {
		t.Fatal(err)
	}
	h := &ClientHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default()}
	form := url.Values{"domain": {"renamed.example"}, "upstream_port": {"10001"}}
	req := httptest.NewRequest(http.MethodPost, "/app/routes/7/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "7")
	ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
	ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: 1, Role: "client"})
	rec := httptest.NewRecorder()
	h.RouteEditSave(rec, req.WithContext(ctx))
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || strings.Contains(loc, "err=") {
		t.Fatalf("edit did not save: %d %q", rec.Code, loc)
	}
	var status, domain string
	var verified int
	if err := db.QueryRow("SELECT status, domain, domain_verified FROM routes WHERE id=7").Scan(&status, &domain, &verified); err != nil {
		t.Fatal(err)
	}
	if status != "disabled" || domain != "renamed.example" || verified != 0 {
		t.Errorf("edited route = %q, %q, verified=%d; want disabled with a new, unverified domain", status, domain, verified)
	}
}
