package handlers

import (
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/accesslog"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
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
			// The client inventory uses MySQL GROUP_CONCAT syntax.
			if path == "/admin/clients/export.csv" {
				mysql := openTestDBHandlers(t)
				defer mysql.Close()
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
