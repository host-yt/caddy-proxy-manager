package handlers

import (
	"context"
	"database/sql"
	"io"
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
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
)

// pushQueueHandlers wires AdminHandlers whose push service only records the
// durable marker: the long debounce keeps any live /load from firing.
func pushQueueHandlers(db *sql.DB) *AdminHandlers {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &AdminHandlers{
		DB:     func() *sql.DB { return db },
		Logger: logger,
		Routes: &routes.Service{DB: db, Logger: logger, BgCtx: context.Background(), PushDebounceMs: 3_600_000},
	}
}

// serveAsSuperAdmin runs handler on req with the {id} URL param set and a
// super-admin session, failing the test if it redirects with an error flash.
func serveAsSuperAdmin(t *testing.T, handler http.HandlerFunc, req *http.Request, id string) {
	t.Helper()
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", id)
	ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
	ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: 1, Role: "super_admin"})
	rec := httptest.NewRecorder()
	handler(rec, req.WithContext(ctx))
	if loc := rec.Header().Get("Location"); strings.Contains(loc, "err=") {
		t.Fatalf("%s %s failed: %s", req.Method, req.URL.Path, loc)
	}
}

// Deleting a CA must queue a durable push to the nodes that trusted it, or they
// keep accepting its certificates until drift reconcile notices.
func TestMTLSDeleteCA_PushesAffectedNodes(t *testing.T) {
	db := mtlsTLSEditDB(t)
	if _, err := db.Exec(`UPDATE routes SET require_client_cert = 1, mtls_ca_id = 1 WHERE id = 7`); err != nil {
		t.Fatal(err)
	}
	st, err := installstate.New(t.TempDir(), strings.Repeat("x", 32))
	if err != nil {
		t.Fatal(err)
	}
	h := pushQueueHandlers(db)
	h.State = st
	serveAsSuperAdmin(t, h.MTLSDeleteCA, httptest.NewRequest(http.MethodPost, "/admin/mtls/ca/1/delete", nil), "1")
	if countRows(t, db, `SELECT COUNT(*) FROM mtls_cas WHERE id = 1`) != 0 {
		t.Fatalf("CA still present")
	}
	if countRows(t, db, `SELECT COUNT(*) FROM node_push_pending WHERE node_id = 1`) != 1 {
		t.Fatalf("no durable push queued for the node that trusted the CA")
	}
}

// A route with no path rules is emitted without the RBAC callback, so adding
// the first rule must queue a push or the rule is never enforced.
func TestMTLSPathRuleCreate_PushesServingNodes(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, s := range []string{
		`UPDATE routes SET require_client_cert = 1, mtls_ca_id = 1 WHERE id = 7`,
		`INSERT INTO mtls_roles (id, ca_id, name) VALUES (1, 1, 'ops')`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	form := url.Values{"path_pattern": {"/admin"}, "role_id": {"1"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/hosts/7/mtls-path-rules", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	serveAsSuperAdmin(t, pushQueueHandlers(db).MTLSPathRuleCreate, req, "7")
	if countRows(t, db, `SELECT COUNT(*) FROM mtls_path_rules WHERE route_id = 7`) != 1 {
		t.Fatalf("rule not saved")
	}
	if countRows(t, db, `SELECT COUNT(*) FROM node_push_pending WHERE node_id = 1`) != 1 {
		t.Fatalf("no durable push queued for the node serving the route")
	}
}
