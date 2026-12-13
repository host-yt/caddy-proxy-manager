package routes

import (
	"context"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/accesslog"
)

func TestNodeHTTPConfigAttribution(t *testing.T) {
	db := seedFanoutRoute(t)
	for _, q := range []string{
		`UPDATE routes SET domain='shop.example', aliases='*.shop.example,verified.example,unverified.example',
		   aliases_verified='*.shop.example,verified.example', wildcard_enabled=1, wildcard_zone='shop.example' WHERE id=1`,
		`INSERT INTO dns_providers (name, provider, api_token_enc) VALUES ('shop.example', 'cloudflare', 'enc')`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, path_prefix, upstream_port, status, domain_verified, expires_at)
		   VALUES (2,1,2,'demo.shop.example','',8080,'pending_dns',0,NULL),
		          (3,1,2,'demo.shop.example','/api',8080,'active',0,NULL),
		          (4,1,2,'panel.shop.example','',8080,'active',1,NULL),
		          (5,1,2,'expired.shop.example','',8080,'active',1,'2020-01-01'),
		          (6,1,1,'anchor-only.example','',8080,'active',1,NULL),
		          (7,1,2,'shop.example','/api',8080,'pending_dns',0,NULL)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	svc := quietService(db)
	svc.PanelPublicHost, svc.PanelInternalHost, svc.PanelInternalPort = "panel.shop.example", "panel", 8080
	svc.DNS01ModuleAvailable = true
	svc.DecryptSecret = func(string) (string, error) { return testCFToken, nil }
	load := func() accesslog.NodeRouteIndex {
		t.Helper()
		cfg, err := svc.NodeHTTPConfig(context.Background(), 2)
		if err != nil {
			t.Fatal(err)
		}
		idx, err := accesslog.NewNodeRouteIndex(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return idx
	}
	idx := load()
	for _, tc := range []struct {
		host, uri string
		want      int64
	}{
		{"shop.example", "/api/orders", 1},
		{"demo.shop.example", "/", 1},
		{"demo.shop.example", "/api/orders", 1},
		{"expired.shop.example", "/", 1},
		{"verified.example", "/", 1},
		{"unverified.example", "/", 0},
		{"anchor-only.example", "/", 0},
		{"panel.shop.example", "/auth/reset?token=sample", 0},
	} {
		if got, ok := idx.Resolve(tc.host, tc.uri); got != tc.want || ok != (tc.want != 0) {
			t.Errorf("%s%s: got %d,%v; want %d", tc.host, tc.uri, got, ok, tc.want)
		}
	}
	svc.DNS01ModuleAvailable = false
	if got, ok := load().Resolve("demo.shop.example", "/"); ok {
		t.Errorf("wildcard without DNS-01 resolved to %d", got)
	}
	if _, err := db.Exec(`UPDATE services SET status='suspended' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if got, ok := load().Resolve("verified.example", "/"); ok {
		t.Errorf("suspended service resolved to %d", got)
	}
}
