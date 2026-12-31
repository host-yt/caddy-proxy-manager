package handlers

import (
	"database/sql"
	"encoding/csv"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/accesslog"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestCSVCachePolicy(t *testing.T) {
	db := mtlsTLSEditDB(t)
	t.Cleanup(func() { routeCSVLimiter.Delete("1:7") })
	dbf := func() *sql.DB { return db }
	logs := accesslog.New(dbf, 100)
	admin := &AdminHandlers{DB: dbf, Logger: slog.Default(), AccessLogs: logs}
	client := &ClientHandlers{DB: dbf, Logger: slog.Default(), AccessLogs: logs}
	for path, handler := range map[string]http.HandlerFunc{
		"/admin/hosts/export.csv":          admin.HostsExport,
		"/admin/hosts/7/rollups.csv":       admin.HostsRollupCSV,
		"/admin/tunnels/7/usage.csv":       admin.TunnelsUsageCSV,
		"/admin/alerts/export.csv":         admin.AlertsExport,
		"/admin/legacy-aliases/export.csv": admin.LegacyAliasesExport,
		"/admin/clients/export.csv":        admin.ClientsExport,
		"/app/routes/export.csv":           client.RouteExport,
		"/app/routes/7/logs/export.csv":    client.RouteLogsCSV,
	} {
		t.Run(path, func(t *testing.T) {
			// Keep coverage of the MariaDB aggregation when configured.
			if path == "/admin/clients/export.csv" {
				mysql := openTestDBHandlers(t)
				defer mysql.Close()
				prev := store.Driver()
				store.SetDriver("mysql")
				defer store.SetDriver(prev)
				handler = (&AdminHandlers{DB: func() *sql.DB { return mysql }, Logger: slog.Default()}).ClientsExport
			}
			sess := &auth.Session{UserID: 1, Role: "super_admin", CSRFToken: path}
			t.Cleanup(func() { logsExportLimiter.Delete("sess:" + path) })
			if strings.HasPrefix(path, "/app/") {
				sess.Role = "client"
			}
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r = withNodeID(r.WithContext(middleware.ContextWithSession(r.Context(), sess)), "7")
			w := httptest.NewRecorder()
			middleware.SecurityHeaders(handler).ServeHTTP(w, r)
			if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") {
				t.Fatalf("expected CSV, got %d %q", w.Code, w.Header().Get("Content-Type"))
			}
			if got := w.Result().Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q", got)
			}
		})
	}
}

func TestSQLiteInventoryExports(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := limitedAdminHandlers(db)
	packageExec(t, db, `INSERT INTO plans (id, name, node_group_id, max_domains) VALUES (2, 'advanced', 1, 0)`)
	packageExec(t, db, `INSERT INTO services (client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		VALUES (1, 'other', '10.9.9.8', 10000, 20000, 2, 1), (1, 'third', '10.9.9.7', 10000, 20000, 1, 1)`)
	packageExec(t, db, "INSERT INTO host_groups (id, name) VALUES (8, 'production')")
	packageExec(t, db, "UPDATE routes SET group_id=8 WHERE id=7")
	export := func(handler http.HandlerFunc, path string) [][]string {
		t.Helper()
		sess := &auth.Session{UserID: 1, Role: "super_admin", CSRFToken: path}
		t.Cleanup(func() { logsExportLimiter.Delete("sess:" + path) })
		r := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		handler(w, r.WithContext(middleware.ContextWithSession(r.Context(), sess)))
		rows, err := csv.NewReader(w.Body).ReadAll()
		if w.Code != http.StatusOK || err != nil {
			t.Fatalf("%s: status %d, error %v", path, w.Code, err)
		}
		return rows
	}
	if rows := export(h.ClientsExport, "/admin/clients/export.csv"); len(rows) != 2 || rows[1][2] != "advanced/basic" || rows[1][5] != "3" {
		t.Fatalf("client plans: %v", rows)
	}
	if rows := export(h.HostsExport, "/admin/hosts/export.csv?group_id=8"); len(rows) != 2 || rows[1][1] != "locked.example" {
		t.Fatalf("matching group: %v", rows)
	}
	if rows := export(h.HostsExport, "/admin/hosts/export.csv?group_id=9"); len(rows) != 1 {
		t.Fatalf("other group: %v", rows)
	}
}
