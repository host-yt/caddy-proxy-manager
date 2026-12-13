package routes

import (
	"context"
	"log/slog"
	"testing"
)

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
