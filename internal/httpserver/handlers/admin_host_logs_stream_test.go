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

func TestHostsLogsStreamRevalidatesAccess(t *testing.T) {
	rdb := portalTestRedis(t)
	for _, change := range []string{"logout", "epoch revocation", "route scope removed"} {
		t.Run(change, func(t *testing.T) {
			db := openManualCertScopeDB(t)
			db.SetMaxOpenConns(1)
			exec := func(query string) {
				t.Helper()
				if _, err := db.Exec(query); err != nil {
					t.Fatal(err)
				}
			}
			exec("ALTER TABLE users ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0")

			sessions := auth.NewSessionManager(rdb, "log_test", false, "lax", time.Minute)
			sessions.SetEpochSource(db)
			h := &AdminHandlers{
				Logger:          slog.Default(),
				Sessions:        sessions,
				AdminScope:      adminscope.New(func() *sql.DB { return db }),
				AccessLogBroker: accesslog.NewBroker(),
			}
			r := chi.NewRouter()
			r.Use(middleware.LoadSession(sessions))
			r.Use(middleware.RequireRole("admin"))
			const path = "/admin/hosts/11/logs/stream"
			r.Get("/admin/hosts/{id}/logs/stream", h.HostsLogsStream)
			srv := httptest.NewServer(r)
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			if _, err := sessions.Create(ctx, rec, req, auth.NewSession{UserID: 20, Role: "admin", Restricted: true}); err != nil {
				t.Fatal(err)
			}
			for _, c := range rec.Result().Cookies() {
				req.AddCookie(c)
			}
			destroy := func() {
				sessions.Destroy(context.Background(), httptest.NewRecorder(), req)
			}
			defer destroy()

			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("stream status = %d", resp.StatusCode)
			}
			body := bufio.NewReader(resp.Body)
			readLine := func(want string) {
				t.Helper()
				line, err := body.ReadString('\n')
				if err != nil || !strings.HasPrefix(line, want) {
					t.Fatalf("stream line = %q, err = %v; want prefix %q", line, err, want)
				}
			}
			readLine("data: connected\n")
			readLine("\n")
			h.AccessLogBroker.Publish(accesslog.Entry{RouteID: 11, URI: "/visible"})
			readLine("event: log\n")
			readLine("data: ")
			readLine("\n")

			switch change {
			case "logout":
				destroy()
			case "epoch revocation":
				// Simulate a committed epoch bump before the Redis purge.
				exec("UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = 20")
			case "route scope removed":
				exec("DELETE FROM admin_client_scope WHERE admin_user_id = 20")
			}
			h.AccessLogBroker.Publish(accesslog.Entry{RouteID: 11})
			if line, err := body.ReadString('\n'); line != "" || !errors.Is(err, io.EOF) {
				t.Fatalf("revoked stream should end before sending another event; got %q, err = %v", line, err)
			}
		})
	}
}
