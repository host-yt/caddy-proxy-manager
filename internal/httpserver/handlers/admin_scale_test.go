package handlers

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func openScaleTestDB(t *testing.T) *sql.DB {
	t.Helper()
	prev := store.Driver()
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := store.Open(context.Background(), "sqlite3", sqlitetest.MigratedCopy(t, "hpg.db"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	// The shared fixtures reference a node group and plan they do not create.
	if _, err := db.Exec("PRAGMA foreign_keys = OFF"); err != nil {
		t.Fatal(err)
	}
	return db
}

// The traffic summaries aggregate before they join: totals, time window and
// tenant scope must survive that.
func TestDashboardTopTraffic(t *testing.T) {
	db := openScaleTestDB(t)
	f := seedHostStats(t, db)
	ctx := context.Background()
	hour := time.Now().UTC().Truncate(time.Hour)
	for _, row := range []struct {
		route       int64
		at          time.Time
		reqs, bytes int64
	}{
		{f.rA, hour.Add(-time.Hour), 5, 100},
		{f.rA, hour.Add(-2 * time.Hour), 7, 200},
		{f.rB, hour.Add(-time.Hour), 1, 50},
		{f.rC, hour.Add(-time.Hour), 3, 9000},
		{f.rC, hour.Add(-48 * time.Hour), 100, 1000},      // outside 24h, inside 7d
		{f.rA, hour.Add(-20 * 24 * time.Hour), 999, 1e12}, // outside both
	} {
		if _, err := db.Exec("INSERT INTO log_rollups (route_id, bucket_start, requests, bytes_resp) VALUES (?,?,?,?)",
			row.route, row.at, row.reqs, row.bytes); err != nil {
			t.Fatal(err)
		}
	}
	h := &AdminHandlers{Logger: slog.Default()}

	routes := h.dashboardTopRoutes(ctx, db, dashScope{})
	if len(routes) != 3 || routes[0].RouteID != f.rA || routes[0].Requests != 12 || routes[1].RouteID != f.rC || routes[1].Requests != 3 {
		t.Errorf("top routes: %+v", routes)
	}
	clients := h.dashboardTopClients(ctx, db, dashScope{})
	if len(clients) != 2 || clients[0].ClientID != f.clients[1] || clients[0].BandwidthBytes != 10000 || clients[1].BandwidthBytes != 350 {
		t.Errorf("top clients: %+v", clients)
	}
	own := dashScope{scoped: true, ids: []int64{f.clients[0]}}
	if got := h.dashboardTopRoutes(ctx, db, own); len(got) != 2 {
		t.Errorf("scoped top routes leaked another tenant: %+v", got)
	}
	if got := h.dashboardTopClients(ctx, db, own); len(got) != 1 || got[0].ClientID != f.clients[0] {
		t.Errorf("scoped top clients leaked another tenant: %+v", got)
	}
}

func TestUsersListIsPaged(t *testing.T) {
	db := openScaleTestDB(t)
	for i := range 120 {
		if _, err := db.Exec("INSERT INTO users (email, password_hash, role) VALUES (?, 'x', 'client')", fmt.Sprintf("paged-%03d@example.test", i)); err != nil {
			t.Fatal(err)
		}
	}
	tpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default(), Templates: tpls}
	page := func(query string) string {
		t.Helper()
		w := httptest.NewRecorder()
		h.UsersList(w, httptest.NewRequest(http.MethodGet, "/admin/users?q=paged-"+query, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d", query, w.Code)
		}
		return w.Body.String()
	}
	const row = `id="usr-act-`
	first := page("")
	if n := strings.Count(first, row); n != 50 {
		t.Errorf("first page has %d users, want 50", n)
	}
	if !strings.Contains(first, "120 users") || !strings.Contains(first, "page=2") || !strings.Contains(first, "q=paged-") {
		t.Error("first page lacks the total or a next link that keeps the filter")
	}
	// Past the end shows the last page.
	last := page("&page=99")
	if n := strings.Count(last, row); n != 20 || !strings.Contains(last, "paged-119@") {
		t.Errorf("last page has %d users, want 20", n)
	}
}
