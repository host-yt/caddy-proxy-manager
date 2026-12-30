package routes

import (
	"context"
	"log/slog"
	"slices"
	"testing"
)

func TestStoredStreamScreensReservedPrimaryOnlyWithoutPool(t *testing.T) {
	db := lifecycleDB(t)
	t.Setenv("REDIS_ADDR", "10.0.0.9:10001") // service 1's address on the legacy port
	t.Setenv("APP_INTERNAL_HOST", "10.0.0.2")
	t.Setenv("CADDY_ADMIN_URL", "")
	for _, q := range []string{
		`INSERT INTO stream_routes (id, service_id, caddy_node_id, protocol, listen_port, upstream_port, status)
		   VALUES (1, 1, 1, 'tcp', 15000, 10001, 'active'), (2, 1, 1, 'tcp', 15001, 10001, 'active')`,
		`INSERT INTO stream_upstreams (stream_route_id, address) VALUES (1, '10.0.0.9:10002')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	streams, err := svc.buildStreamsForNode(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(streams) != 1 || streams[0].ID != 1 ||
		len(streams[0].Upstreams) != 1 || streams[0].Upstreams[0].Address != "10.0.0.9:10002" {
		t.Fatalf("want only the stream using the safe pool, got %+v", streams)
	}
	var parked string
	if err := db.QueryRow("SELECT GROUP_CONCAT(id) FROM stream_routes WHERE quarantined_at IS NOT NULL").Scan(&parked); err != nil || parked != "2" {
		t.Fatalf("want only stream 2 quarantined, got %q, err=%v", parked, err)
	}
}

func TestStoredHTTPHostStreamPreservesIPv6(t *testing.T) {
	db := lifecycleDB(t)
	if _, err := db.Exec(`INSERT INTO stream_routes
		(service_id, caddy_node_id, protocol, listen_port, upstream_port, status, match_mode, match_values)
		VALUES (1, 1, 'tcp', 15000, 10001, 'active', 'http_host', '2001:0DB8::1,2001:0db8::1,2001:db8::1,app.example')`); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db}
	streams, err := svc.buildStreamsForNode(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"2001:0db8::1", "2001:db8::1", "app.example"}
	if len(streams) != 1 || !slices.Equal(streams[0].MatchValues, want) {
		t.Fatalf("stored stream = %+v, want matchers %v", streams, want)
	}
}

func TestStoredHTTPHostStreamPreservesRootDot(t *testing.T) {
	db := lifecycleDB(t)
	if _, err := db.Exec(`INSERT INTO stream_routes
		(service_id, caddy_node_id, protocol, listen_port, upstream_port, status, match_mode, match_values)
		VALUES (1, 1, 'tcp', 15000, 10001, 'active', 'http_host', 'App.Example.com.,app.example.com,app.example.com.')`); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db}
	streams, err := svc.buildStreamsForNode(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"app.example.com.", "app.example.com"}
	if len(streams) != 1 || !slices.Equal(streams[0].MatchValues, want) {
		t.Fatalf("stored stream = %+v, want distinct matchers %v", streams, want)
	}
}

// A suspended service's L4 streams must leave the node too: the stream's node
// is rebuilt on suspend and the builder skips streams of inactive services.
// Resume brings back only streams that are themselves still active.
func TestSuspendDropsServiceStreams(t *testing.T) {
	db := lifecycleDB(t)
	for _, q := range []string{
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES (2, 'edge2', 'http://127.0.0.1:1', 1, 1)`,
		`INSERT INTO stream_routes (id, service_id, caddy_node_id, protocol, listen_port, upstream_port, status)
		   VALUES (1, 1, 2, 'tcp', 25565, 25565, 'active'), (2, 1, 2, 'tcp', 25566, 25566, 'disabled')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	ctx := context.Background()
	streams := func() int {
		t.Helper()
		got, err := svc.buildStreamsForNode(ctx, 2)
		if err != nil {
			t.Fatalf("build streams: %v", err)
		}
		return len(got)
	}

	nodes, err := svc.serviceNodes(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range nodes {
		found = found || n == 2
	}
	if !found {
		t.Errorf("service nodes = %v, want the stream-only node 2 included", nodes)
	}
	if n := streams(); n != 1 {
		t.Fatalf("streams before suspend = %d, want 1", n)
	}
	if err := svc.SuspendService(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if n := streams(); n != 0 {
		t.Errorf("streams of suspended service = %d, want 0", n)
	}
	if err := svc.ResumeService(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if n := streams(); n != 1 {
		t.Errorf("streams after resume = %d, want 1 (the disabled one stays off)", n)
	}
}

// DeleteService runs in one transaction and unlinks the routes' WAF history so
// a reused SQLite route id cannot inherit it.
func TestDeleteServiceDetachesWAFEvents(t *testing.T) {
	db := lifecycleDB(t)
	if _, err := db.Exec(`INSERT INTO waf_events (route_id, ts, severity, rule_id, action) VALUES (10, '2026-01-01 00:00:00', 'low', 'r', 'detected')`); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	if err := svc.DeleteService(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	var routes, linked int
	if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM routes), (SELECT COUNT(*) FROM waf_events WHERE route_id IS NOT NULL)`).Scan(&routes, &linked); err != nil {
		t.Fatal(err)
	}
	if routes != 0 || linked != 0 {
		t.Errorf("routes=%d linked waf events=%d, want 0/0", routes, linked)
	}
}
