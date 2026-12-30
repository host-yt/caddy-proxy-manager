package handlers

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/accesslog"
	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

// An open live-log stream must stop delivering once the session is logged
// out, the user's epoch is bumped, or the route leaves the admin's scope.
func TestHostsLogsStreamRevalidatesAccess(t *testing.T) {
	rdb := portalTestRedis(t)
	prev := logStreamRecheck
	logStreamRecheck = 0
	t.Cleanup(func() { logStreamRecheck = prev })

	for _, change := range []string{"logout", "epoch revocation", "route scope removed", "route replaced"} {
		t.Run(change, func(t *testing.T) {
			db := openManualCertScopeDB(t)
			db.SetMaxOpenConns(1)
			exec := func(query string) {
				t.Helper()
				if _, err := db.Exec(query); err != nil {
					t.Fatal(err)
				}
			}
			sessions := auth.NewSessionManager(rdb, "log_stream_test", false, "lax", time.Minute)
			sessions.SetEpochSource(db)
			h := &AdminHandlers{
				DB:              func() *sql.DB { return db },
				Logger:          slog.Default(),
				Sessions:        sessions,
				AdminScope:      adminscope.New(func() *sql.DB { return db }),
				AccessLogBroker: accesslog.NewBroker(),
			}
			r := chi.NewRouter()
			r.Use(middleware.LoadSession(sessions))
			r.Use(middleware.RequireRole("admin"))
			r.Get("/admin/hosts/{id}/logs/stream", h.HostsLogsStream)
			srv := httptest.NewServer(r)
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/admin/hosts/11/logs/stream", nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			if _, err := sessions.Create(ctx, rec, req, auth.NewSession{UserID: 20, Email: "admin@example.test", Role: "admin", Restricted: true}); err != nil {
				t.Fatal(err)
			}
			req.AddCookie(cookieNamed(rec, "log_stream_test"))
			destroy := func() { _ = sessions.Destroy(context.Background(), httptest.NewRecorder(), req) }
			defer destroy()

			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("stream status = %d", resp.StatusCode)
			}
			body := bufio.NewReader(resp.Body)
			expect := func(prefixes ...string) {
				t.Helper()
				for _, want := range prefixes {
					line, err := body.ReadString('\n')
					if err != nil || !strings.HasPrefix(line, want) {
						t.Fatalf("stream line = %q, err = %v; want prefix %q", line, err, want)
					}
				}
			}
			expect("data: connected", "\n")
			h.AccessLogBroker.Publish(accesslog.Entry{RouteID: 11, URI: "/visible"})
			expect("event: log", "data: ", "\n")

			hidden := accesslog.Entry{RouteID: 11, URI: "/hidden"}
			switch change {
			case "route replaced":
				hidden.Binding = "replacement"
			case "logout":
				destroy()
			case "epoch revocation":
				// A committed epoch bump whose Redis purge never happened.
				exec("UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = 20")
			case "route scope removed":
				exec("DELETE FROM admin_client_scope WHERE admin_user_id = 20")
			}
			h.AccessLogBroker.Publish(hidden)
			if line, err := body.ReadString('\n'); line != "" || !errors.Is(err, io.EOF) {
				t.Fatalf("revoked stream must end without another event; got %q, err = %v", line, err)
			}
		})
	}
}
