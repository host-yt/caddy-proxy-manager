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
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	_ "modernc.org/sqlite"
)

func openInternalPlanDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE plans (
		id INTEGER PRIMARY KEY, name TEXT UNIQUE, reseller_id INTEGER, kind TEXT,
		node_group_id INTEGER, max_domains INTEGER, max_ports INTEGER, ssl_enabled INTEGER,
		path_routing_enabled INTEGER, wildcard_enabled INTEGER, websocket_enabled INTEGER,
		external_proxy_enabled INTEGER, allow_egress_ip INTEGER, rate_limit_rpm INTEGER,
		wg_key_rotation_days INTEGER
	)`); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestEnsureAdminPlanRequiresPlatformOwnership(t *testing.T) {
	db := openInternalPlanDB(t)
	ctx := context.Background()
	if _, err := db.Exec(`INSERT INTO plans (name, node_group_id, reseller_id, ssl_enabled) VALUES (?, 1, 7, 0)`, internalAdminPlanName); err != nil {
		t.Fatal(err)
	}
	if id, err := ensureAdminPlan(ctx, db, 1); err == nil || id != 0 {
		t.Fatalf("reseller plan was accepted: id=%d err=%v", id, err)
	}
	if _, err := db.Exec(`UPDATE plans SET name='legacy-plan' WHERE reseller_id=7`); err != nil {
		t.Fatal(err)
	}
	id, err := ensureAdminPlan(ctx, db, 1)
	if err != nil {
		t.Fatal(err)
	}
	var owner sql.NullInt64
	var ssl bool
	if err := db.QueryRow(`SELECT reseller_id, ssl_enabled FROM plans WHERE id=?`, id).Scan(&owner, &ssl); err != nil || owner.Valid || !ssl {
		t.Fatalf("expected a platform SSL plan: owner=%v ssl=%v err=%v", owner, ssl, err)
	}
	if got, err := ensureAdminPlan(ctx, db, 1); err != nil || got != id {
		t.Fatalf("platform plan was not reused: id=%d err=%v", got, err)
	}
}

func TestResellerPlanWritesRejectInternalName(t *testing.T) {
	db := openInternalPlanDB(t)
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	if _, err := db.Exec(`INSERT INTO plans (id, name, node_group_id, reseller_id) VALUES (1, 'ordinary', 1, 7)`); err != nil {
		t.Fatal(err)
	}

	h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default()}
	router := chi.NewRouter()
	router.Post("/admin/plans", h.PlansCreate)
	router.Post("/admin/plans/{id}/edit", h.PlansUpdate)
	for _, path := range []string{"/admin/plans", "/admin/plans/1/edit"} {
		form := url.Values{"name": {" _ADMIN-SELF "}, "node_group_id": {"1"}, "max_domains": {"1"}, "max_ports": {"1"}}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{ResellerID: 7, Role: "reseller"}))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		location, err := url.Parse(rec.Header().Get("Location"))
		if err != nil || rec.Code != http.StatusSeeOther || location.Query().Get("err") != "plan name is reserved" {
			t.Fatalf("%s: status=%d location=%q err=%v", path, rec.Code, rec.Header().Get("Location"), err)
		}
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM plans WHERE name <> 'ordinary'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unexpected plan write: count=%d err=%v", count, err)
	}
}

func TestResellerPlanNameReservationMySQL(t *testing.T) {
	db := openTestDBHandlers(t)
	t.Cleanup(func() { db.Close() })
	prev := store.Driver()
	store.SetDriver("mysql")
	t.Cleanup(func() { store.SetDriver(prev) })
	for _, tc := range []struct {
		name string
		want bool
	}{
		{internalAdminPlanName, true},
		{"_ADMIN-SELF", true},
		{"_ádmin-self", true},
		{"customer-plan", false},
	} {
		if got, err := resellerPlanNameReserved(context.Background(), db, tc.name); err != nil || got != tc.want {
			t.Errorf("reservation for %q = %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
}
