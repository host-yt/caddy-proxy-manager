package handlers

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

// Keep session creation and the handler's real session sweep offline.
type deletionRedis struct {
	keys     map[string]string
	deadline time.Time
}

func (d *deletionRedis) DialHook(next redis.DialHook) redis.DialHook { return next }

func (d *deletionRedis) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (d *deletionRedis) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		switch c := cmd.(type) {
		case *redis.ScanCmd:
			d.deadline, _ = ctx.Deadline()
			keys := make([]string, 0, len(d.keys))
			for key := range d.keys {
				if strings.HasPrefix(key, strings.TrimSuffix(cmd.Args()[3].(string), "*")) {
					keys = append(keys, key)
				}
			}
			*c = *redis.NewScanCmdResult(keys, 0, nil)
		case *redis.StatusCmd:
			d.keys[cmd.Args()[1].(string)] = string(cmd.Args()[2].([]byte))
			c.SetVal("OK")
		case *redis.StringCmd:
			c.SetVal(d.keys[cmd.Args()[1].(string)])
		case *redis.IntCmd:
			delete(d.keys, cmd.Args()[1].(string))
			c.SetVal(1)
		default:
			return fmt.Errorf("unexpected command %s", cmd.Name())
		}
		return nil
	}
}

func TestClientDeletionReleasesNodesAndSessions(t *testing.T) {
	for _, path := range []string{"panel", "api", "staff", "fanout"} {
		t.Run(path, func(t *testing.T) {
			ctx := context.Background()
			prev := store.Driver()
			t.Cleanup(func() { store.SetDriver(prev) })
			db, err := store.Open(ctx, "sqlite3", sqlitetest.MigratedCopy(t, "delete.db"), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			exec := func(q string) {
				t.Helper()
				if _, err := db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			exec(`INSERT INTO users (id, email, password_hash, role) VALUES
			      (1, 'a@example.test', 'x', 'client'), (2, 'b@example.test', 'x', 'client'), (3, 'admin@example.test', 'x', 'super_admin')`)
			exec("INSERT INTO clients (id, user_id) VALUES (10, 1), (20, 2)")
			exec("INSERT INTO node_groups (id, name) VALUES (1, 'g')")
			exec("INSERT INTO plans (id, name, node_group_id, max_domains) VALUES (1, 'p', 1, 0)")
			exec(`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
			      VALUES (1, 10, 'first', '10.9.9.9', 10000, 20000, 1, 1), (2, 20, 'second', '10.9.9.8', 10000, 20000, 1, 1)`)
			exec(`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, max_routes, approved_at)
			      VALUES (1, 'edge1', 'http://127.0.0.1:1', 1, 3, CURRENT_TIMESTAMP),
			             (2, 'stream', 'http://127.0.0.1:2', 1, 0, CURRENT_TIMESTAMP)`)
			exec(`INSERT INTO stream_routes (service_id, caddy_node_id, protocol, listen_port, upstream_port, status)
			      VALUES (1, 2, 'tcp', 10500, 10500, 'active')`)
			wantNodes := 2
			if path == "fanout" {
				exec("UPDATE node_groups SET mode = 'active_active'")
				exec(`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, max_routes, approved_at)
				      VALUES (3, 'edge3', 'http://127.0.0.1:3', 1, 3, CURRENT_TIMESTAMP)`)
				wantNodes++
			}
			if path == "staff" {
				exec("UPDATE users SET role = 'admin' WHERE id = 1")
			}
			keys := map[string]string{"hpg:sess2:old": `{"user_id":1}`, "hpg:sess2:other": `{"user_id":2}`}
			sweep := &deletionRedis{keys: keys}
			rdb := redis.NewClient(&redis.Options{})
			defer func() { _ = rdb.Close() }()
			rdb.AddHook(sweep)
			logger := discardLoggerWP3()
			svc := &routes.Service{DB: db, Logger: logger, BgCtx: cancelledCtxWP3()}
			h := &AdminHandlers{
				DB: func() *sql.DB { return db }, Routes: svc, Logger: logger,
				Sessions: auth.NewSessionManager(rdb, "session", false, "lax", time.Hour),
			}
			for i := 0; i < 3; i++ {
				if _, err := svc.Create(ctx, 10, routes.CreateInput{
					ServiceID: 1, Domain: fmt.Sprintf("r%d.example", i), UpstreamPort: 10001 + i, Disabled: true,
				}); err != nil {
					t.Fatal(err)
				}
			}
			if countRows(t, db, "SELECT COUNT(*) FROM caddy_nodes WHERE current_routes = 3") != wantNodes-1 {
				t.Fatal("expected every HTTP node to be full")
			}
			exec("DELETE FROM node_push_pending")
			api := &APIHandlers{DB: h.DB, Routes: svc, Logger: logger, Sessions: h.Sessions}
			router := chi.NewRouter()
			router.Post("/panel/{id}", h.ClientsDelete)
			router.Post("/staff/{id}", h.UsersDelete)
			router.Delete("/api/{id}", api.ClientDelete)
			req := httptest.NewRequest(http.MethodPost, "/panel/10", nil)
			switch path {
			case "staff":
				req = httptest.NewRequest(http.MethodPost, "/staff/1", nil)
			case "api":
				req = httptest.NewRequest(http.MethodDelete, "/api/10", nil)
			}
			ctx = middleware.ContextWithSession(ctx, &auth.Session{UserID: 3, Role: "super_admin"})
			ctx = middleware.ContextWithAPICaller(ctx, &middleware.APICaller{UserID: 3, Role: "super_admin"})
			rec := httptest.NewRecorder()
			start := time.Now()
			router.ServeHTTP(rec, req.WithContext(ctx))
			// The session sweep receives the same context as the database delete.
			if budget := sweep.deadline.Sub(start); budget < 30*time.Second {
				t.Errorf("delete budget = %v, want at least 30s", budget)
			}
			if len(keys) != 1 || keys["hpg:sess2:other"] == "" {
				t.Errorf("unexpected sessions after delete: %v", keys)
			}
			for _, q := range []string{
				"SELECT COUNT(*) FROM users WHERE id = 1", "SELECT COUNT(*) FROM clients WHERE id = 10",
				"SELECT COUNT(*) FROM services WHERE client_id = 10", "SELECT COUNT(*) FROM routes",
				"SELECT COUNT(*) FROM stream_routes", "SELECT COUNT(*) FROM caddy_nodes WHERE current_routes <> 0",
			} {
				if countRows(t, db, q) != 0 {
					t.Fatalf("%s after delete, response %d %s", q, rec.Code, rec.Body.String())
				}
			}
			if countRows(t, db, "SELECT COUNT(*) FROM node_push_pending") != wantNodes {
				t.Fatal("expected push markers for HTTP and stream nodes")
			}
			if _, err := svc.Create(ctx, 20, routes.CreateInput{
				ServiceID: 2, Domain: "next.example", UpstreamPort: 10001, Disabled: true,
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
