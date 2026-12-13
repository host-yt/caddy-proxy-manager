package routes

import (
	"context"
	"log/slog"
	"testing"
)

func TestBuildSkipsForeignTunnelServiceBackend(t *testing.T) {
	db := migratedSQLite(t)
	for _, stmt := range []string{
		`INSERT INTO node_groups (id, name) VALUES (1, 'g1')`,
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES
		    (1, 'edge1', 'http://192.0.2.1:2019', 1, 1), (2, 'edge2', 'http://192.0.2.2:2019', 1, 1)`,
		`INSERT INTO plans (id, name, node_group_id, kind) VALUES (1, 'npm', 1, 'npm'), (2, 'restricted', 1, 'restricted')`,
		`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip, status) VALUES
		    (2, 1, 'foreign', '100.96.0.3', 'active'), (1, 2, 'own', '100.96.0.3', 'active')`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		   VALUES (1, 1, 'npm', '::ffff:100.96.0.3', 8000, 9000, 1, 1),
		          (2, 1, 'restricted', '100.96.0.3', 8000, 9000, 2, 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme,
		   ssl_enabled, status, kind, domain_verified, backend_ip_override) VALUES
		    (10, 1, 1, 'fallback.example', 8080, 'http', 0, 'active', 'proxy', 1, NULL),
		    (11, 1, 1, 'override.example', 8080, 'http', 0, 'active', 'proxy', 1, '10.0.0.8'),
		    (12, 2, 1, 'restricted.example', 8080, 'http', 0, 'active', 'proxy', 1, NULL)`,
		`INSERT INTO route_node_assignments (route_id, node_id) VALUES (10, 2)`,
		`INSERT INTO stream_routes (id, service_id, caddy_node_id, listen_port, upstream_port) VALUES
		    (20, 1, 1, 9000, 8080), (21, 1, 2, 9000, 8080)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("seed %q: %v", stmt, err)
		}
	}
	ctx := context.Background()
	svc := &Service{DB: db, Logger: slog.Default()}
	for _, tc := range []struct {
		nodeID   int64
		httpIDs  []int64
		streamID int64
	}{
		{1, []int64{11, 12}, 0},
		{2, []int64{10}, 21},
	} {
		_, ids, err := svc.buildRoutesForNode(ctx, tc.nodeID)
		if err != nil {
			t.Fatal(err)
		}
		if len(ids) != len(tc.httpIDs) {
			t.Fatalf("node %d HTTP routes = %v, want %v", tc.nodeID, ids, tc.httpIDs)
		}
		for i, id := range ids {
			if id != tc.httpIDs[i] {
				t.Fatalf("node %d HTTP routes = %v, want %v", tc.nodeID, ids, tc.httpIDs)
			}
		}
		streams, err := svc.buildStreamsForNode(ctx, tc.nodeID)
		if err != nil {
			t.Fatal(err)
		}
		if tc.streamID == 0 && len(streams) != 0 || tc.streamID != 0 && (len(streams) != 1 || streams[0].ID != tc.streamID) {
			t.Fatalf("node %d streams = %+v, expected stream ID %d (0 = none)", tc.nodeID, streams, tc.streamID)
		}
	}
}
