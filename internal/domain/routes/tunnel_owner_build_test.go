package routes

import (
	"context"
	"log/slog"
	"slices"
	"testing"
)

// A route's tunnel peer must belong to the service's client and live on the
// node being built. Every node allocates from the same default subnet, so a
// foreign or off-node peer address can be another tenant's peer there.
func TestBuildRoutesBindsTunnelPeerToOwnerAndNode(t *testing.T) {
	db := migratedSQLite(t)
	id := seedWP1(t, db, "", "")
	for _, q := range []string{
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES (2, 'edge2', 'http://n2:2019', 1, 1)`,
		`INSERT INTO route_node_assignments (route_id, node_id) VALUES (10, 2)`,
		`INSERT INTO customer_wg_peer (id, client_id, node_id, peer_group_id, name, assigned_ip, status) VALUES
		  (1, 1, 1, NULL, 'own',          '100.96.0.2', 'active'),
		  (2, 2, 1, NULL, 'foreign',      '100.96.0.3', 'active'),
		  (3, 1, 1, 'g',  'own ha 1',     '100.96.0.4', 'active'),
		  (4, 1, 2, 'g',  'own ha 2',     '100.96.0.5', 'active'),
		  (5, 2, 2, 'g',  'foreign in g', '100.96.0.6', 'active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	ctx := context.Background()
	upstream := func(peer, nodeID int64) string {
		t.Helper()
		if _, err := db.Exec(`UPDATE routes SET via_wg_peer_id = ? WHERE id = ?`, peer, id); err != nil {
			t.Fatal(err)
		}
		built, ids, err := svc.buildRoutesForNode(ctx, nodeID)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(ids, id) {
			return ""
		}
		return pickWP1(t, built, ids, id).UpstreamIP
	}
	for _, tc := range []struct {
		peer, node int64
		want       string
	}{
		{1, 1, "100.96.0.2"}, // own peer on its node
		{1, 2, ""},           // own standalone peer is not reachable from node 2
		{2, 1, ""},           // another client's peer
		{3, 1, "100.96.0.4"}, // HA: this node's member
		{3, 2, "100.96.0.5"}, // HA: fan-out node's own member, never peer 5
	} {
		if got := upstream(tc.peer, tc.node); got != tc.want {
			t.Errorf("peer %d on node %d: upstream %q, want %q", tc.peer, tc.node, got, tc.want)
		}
	}
	// Older edits repeated the base peer address on every HA copy.
	if _, err := db.Exec(`UPDATE routes SET backend_ip_override = '::ffff:100.96.0.4' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	if got := upstream(3, 2); got != "100.96.0.5" {
		t.Errorf("stored HA override on node 2 = %q", got)
	}
	if _, err := db.Exec("UPDATE routes SET backend_ip_override = '100.96.0.6' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	built, ids, err := svc.buildRoutesForNode(ctx, 2)
	if err != nil || !pickWP1(t, built, ids, id).TargetRejected {
		t.Fatalf("foreign override on HA node, err=%v", err)
	}
}

// The SSO tunnel peer follows the same owner and node rule: another client's
// peer is never used as the IdP address, and an HA peer resolves to the
// member on the node being built. (The DNS peer join has the same shape as the
// upstream one covered above.)
func TestBuildRoutesIgnoresForeignSSOPeer(t *testing.T) {
	db := migratedSQLite(t)
	id := seedWP1(t, db, "", "")
	for _, q := range []string{
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES (2, 'edge2', 'http://n2:2019', 1, 1)`,
		`INSERT INTO route_node_assignments (route_id, node_id) VALUES (10, 2)`,
		`INSERT INTO customer_wg_peer (id, client_id, node_id, peer_group_id, name, assigned_ip, status) VALUES
		  (1, 1, 1, NULL, 'own',          '100.96.0.2', 'active'),
		  (2, 2, 1, NULL, 'foreign',      '100.96.0.3', 'active'),
		  (3, 1, 1, 'g',  'own ha 1',     '100.96.0.4', 'active'),
		  (4, 1, 2, 'g',  'own ha 2',     '100.96.0.5', 'active'),
		  (5, 2, 2, 'g',  'foreign in g', '100.96.0.6', 'active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	for _, tc := range []struct {
		peer, node int64
		want       string
	}{
		{1, 1, "100.96.0.2"}, // own peer on its node
		{2, 1, ""},           // another client's peer
		{3, 1, "100.96.0.4"}, // HA: this node's member
		{3, 2, "100.96.0.5"}, // HA: fan-out node's own member, never peer 5
	} {
		if _, err := db.Exec(`UPDATE routes SET sso_via_wg_peer_id = ? WHERE id = ?`, tc.peer, id); err != nil {
			t.Fatal(err)
		}
		built, ids, err := svc.buildRoutesForNode(context.Background(), tc.node)
		if err != nil {
			t.Fatal(err)
		}
		if got := pickWP1(t, built, ids, id).SSOResolver; got != tc.want {
			t.Errorf("peer %d on node %d: SSO resolver %q, want %q", tc.peer, tc.node, got, tc.want)
		}
	}
}
