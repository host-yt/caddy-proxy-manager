package handlers

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/accesslog"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
	"github.com/host-yt/caddy-proxy-manager/internal/wafevents"
)

func TestWAFIngest_RowGetsServingRouteID(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "waf-attr.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'user@example.test', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (1, 1, 'client')`,
		`INSERT INTO node_groups (id, name) VALUES (1, 'group')`,
		`INSERT INTO plans (id, name, node_group_id) VALUES (1, 'basic', 1)`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		   VALUES (1, 1, 'svc', '198.51.100.9', 1, 65535, 1, 1)`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, agent_token_hash)
		   VALUES (1, 'node', 'http://127.0.0.1:1', 1, SHA2('test-agent',256))`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, path_prefix, upstream_port, status, domain_verified)
		   VALUES (1,1,1,'shop.example','',8080,'active',1),
		          (2,1,1,'shop.example','/api',8080,'active',1),
		          (3,1,1,'shop.example','/api/v2',8080,'pending_dns',0),
		          (4,1,1,'panel.example','',8080,'active',1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	svc := &routes.Service{
		DB: db, Logger: slog.Default(), PanelPublicHost: "panel.example",
		PanelInternalHost: "panel", PanelInternalPort: 8080,
	}
	h := &NodeWAFIngestHandler{
		DB:        func() *sql.DB { return db },
		WAFEvents: wafevents.New(func() *sql.DB { return db }),
		Logger:    slog.Default(),
		ResolveRoutes: func(ctx context.Context, id int64) (accesslog.NodeRouteIndex, error) {
			cfg, err := svc.NodeHTTPConfig(ctx, id)
			if err != nil {
				return nil, err
			}
			return accesslog.NewNodeRouteIndex(cfg)
		},
	}
	body := `{"events":[
		{"ts":"2026-06-28T13:54:06Z","severity":"critical","rule_id":"942100","action":"detected","host":"shop.example","uri":"/api/v2/orders","route_id":3},
		{"ts":"2026-06-28T13:54:06Z","severity":"critical","rule_id":"942100","action":"detected","host":"panel.example","uri":"/auth/reset?token=sample","route_id":4}
	]}`
	req := httptest.NewRequest(http.MethodPost, "/api/node/waf/events", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-agent")
	rec := httptest.NewRecorder()
	h.Ingest(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"accepted":2}` {
		t.Fatalf("ingest: got %d body=%s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		host, uri string
		routeID   sql.NullInt64
	}{
		{"shop.example", "/api/v2/orders", sql.NullInt64{Int64: 2, Valid: true}},
		{"panel.example", "/auth/reset", sql.NullInt64{}},
	} {
		var routeID sql.NullInt64
		var uri string
		if err := db.QueryRow("SELECT route_id, uri FROM waf_events WHERE host = ?", tc.host).Scan(&routeID, &uri); err != nil {
			t.Fatal(err)
		}
		if routeID != tc.routeID || uri != tc.uri {
			t.Errorf("%s: stored %v, %q; want %v, %q", tc.host, routeID, uri, tc.routeID, tc.uri)
		}
	}
}
