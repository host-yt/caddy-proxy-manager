package wgpeer

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

// sqliteTunnelNode opens a migrated SQLite DB with one client and one
// tunnel-enabled node, so these tests run without TEST_DB_DSN.
func sqliteTunnelNode(t *testing.T) (*sql.DB, *Service, int64, int64) {
	t.Helper()
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := store.Open(context.Background(), "sqlite3", sqlitetest.MigratedCopy(t, "wgpeer.db"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'c@example.com', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (1, 1, 'c')`,
		`INSERT INTO node_groups (id, name) VALUES (1, 'g')`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, tunnel_enabled, tunnel_subnet,
		        tunnel_next_octet, tunnel_endpoint, tunnel_pubkey, tunnel_listen_port)
		 VALUES (1, 'n1', 'http://n1:2019', 1, 1, '100.96.0.0/24', 2, 'n.example.com:51820', 'PUBNODE', 51820)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return db, newTestSvc(db), 1, 1
}

// Rotation must kill every unused token issued before it: a token names a
// peer, so it would hand out the new keys.
func TestRotateKeyInvalidatesOldTokens(t *testing.T) {
	_, svc, clientID, nodeID := sqliteTunnelNode(t)
	ctx := context.Background()
	peer, oldToken, err := svc.Create(ctx, CreateInput{ClientID: clientID, NodeID: nodeID, Name: "p"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	_, otherToken, err := svc.Create(ctx, CreateInput{ClientID: clientID, NodeID: nodeID, Name: "q"})
	if err != nil {
		t.Fatalf("create other: %v", err)
	}
	newToken, err := svc.RotateKey(ctx, peer.ID)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := svc.ConsumeBootstrap(ctx, oldToken); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("pre-rotation token: want ErrTokenInvalid, got %v", err)
	}
	if _, err := svc.ConsumeBootstrap(ctx, otherToken); err != nil {
		t.Fatalf("unrelated peer's token must still work: %v", err)
	}
	if _, err := svc.ConsumeBootstrap(ctx, newToken); err != nil {
		t.Fatalf("rotation token: %v", err)
	}
}

// The rotation job works from a snapshot of active peers; a peer revoked in
// between must stay revoked, not come back as 'pending'.
func TestRotateKeyKeepsRevocation(t *testing.T) {
	db, svc, clientID, nodeID := sqliteTunnelNode(t)
	ctx := context.Background()
	other, _, err := svc.Create(ctx, CreateInput{ClientID: clientID, NodeID: nodeID, Name: "r"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := svc.Revoke(ctx, other.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RotateKey(ctx, other.ID); !errors.Is(err, ErrPeerRevoked) {
		t.Fatalf("rotating a revoked peer: want ErrPeerRevoked, got %v", err)
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM customer_wg_peer WHERE id = ?`, other.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "revoked" {
		t.Fatalf("revoked peer is %q after rotation attempt", status)
	}
}

// Disabling a node tunnel must withdraw its peers from the agent's snapshot
// and stop bootstrap tokens from releasing credentials, without losing
// either for a later re-enable.
func TestDisabledTunnelServesNoPeersOrCredentials(t *testing.T) {
	db, svc, clientID, nodeID := sqliteTunnelNode(t)
	ctx := context.Background()
	if _, _, err := svc.Create(ctx, CreateInput{ClientID: clientID, NodeID: nodeID, Name: "a"}); err != nil {
		t.Fatalf("create: %v", err)
	}
	_, token, err := svc.Create(ctx, CreateInput{ClientID: clientID, NodeID: nodeID, Name: "b"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	setEnabled := func(v int) {
		t.Helper()
		if _, err := db.Exec(`UPDATE caddy_nodes SET tunnel_enabled = ? WHERE id = ?`, v, nodeID); err != nil {
			t.Fatal(err)
		}
	}

	setEnabled(0)
	if peers, err := svc.PeersForNode(ctx, nodeID, true); err != nil || len(peers) != 0 {
		t.Fatalf("disabled node snapshot: %d peers, err %v; want 0", len(peers), err)
	}
	if res, err := svc.ConsumeBootstrap(ctx, token); !errors.Is(err, ErrTokenInvalid) || res.ServerPrivkey != "" {
		t.Fatalf("disabled node bootstrap: want ErrTokenInvalid and no key, got %v", err)
	}

	setEnabled(1)
	if peers, err := svc.PeersForNode(ctx, nodeID, true); err != nil || len(peers) != 2 {
		t.Fatalf("re-enabled node snapshot: %d peers, err %v; want 2", len(peers), err)
	}
	if _, err := svc.ConsumeBootstrap(ctx, token); err != nil {
		t.Fatalf("token after re-enable: %v", err)
	}
}

// A rotation whose new install token cannot be issued must change nothing:
// the old keys and the old, still unused install link both survive.
func TestRotateKeyFailedIssueKeepsOldLink(t *testing.T) {
	db, svc, clientID, nodeID := sqliteTunnelNode(t)
	ctx := context.Background()
	peer, oldToken, err := svc.Create(ctx, CreateInput{ClientID: clientID, NodeID: nodeID, Name: "p"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := db.Exec(`CREATE TRIGGER no_tokens BEFORE INSERT ON customer_wg_bootstrap
		BEGIN SELECT RAISE(ABORT, 'token insert refused'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RotateKey(ctx, peer.ID); err == nil {
		t.Fatal("rotate: want error when the token cannot be issued")
	}
	res, err := svc.ConsumeBootstrap(ctx, oldToken)
	if err != nil {
		t.Fatalf("old token after failed rotation: %v", err)
	}
	if res.Peer.Pubkey != peer.Pubkey {
		t.Fatalf("keys changed by a failed rotation: %q -> %q", peer.Pubkey, res.Peer.Pubkey)
	}
}

// An HA download must not carry the leg (or PSK) of a sibling whose node
// tunnel is disabled.
func TestHABootstrapSkipsDisabledSibling(t *testing.T) {
	db, svc, clientID, nodeID := sqliteTunnelNode(t)
	ctx := context.Background()
	if _, err := db.Exec(`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, tunnel_enabled, tunnel_subnet,
		        tunnel_next_octet, tunnel_endpoint, tunnel_pubkey, tunnel_listen_port)
		 VALUES (2, 'n2', 'http://n2:2019', 1, 1, '100.97.0.0/24', 2, 'n2.example.com:51820', 'PUBNODE2', 51820)`); err != nil {
		t.Fatal(err)
	}
	_, _, token, err := svc.CreateHA(ctx, CreateHAInput{ClientID: clientID, NodeIDs: []int64{nodeID, 2}, Name: "ha"})
	if err != nil {
		t.Fatalf("create ha: %v", err)
	}
	if _, err := db.Exec(`UPDATE caddy_nodes SET tunnel_enabled = 0 WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	res, err := svc.ConsumeBootstrap(ctx, token)
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	if len(res.HAPeers) != 0 {
		t.Fatalf("download carries %d legs of a disabled node: %+v", len(res.HAPeers), res.HAPeers)
	}
}

func TestRotateAndDownloadWithLegacyUnderscoreEndpoint(t *testing.T) {
	db, svc, clientID, nodeID := sqliteTunnelNode(t)
	if _, err := db.Exec("UPDATE caddy_nodes SET tunnel_endpoint='edge_1.example' WHERE id=?", nodeID); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	peer, _, err := svc.Create(ctx, CreateInput{ClientID: clientID, NodeID: nodeID})
	if err != nil {
		t.Fatal(err)
	}
	token, err := svc.RotateKey(ctx, peer.ID)
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.ConsumeBootstrap(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(RenderConfig(res), "Endpoint = edge_1.example:51820\n") {
		t.Fatal("download lost the legacy endpoint")
	}
}

func TestConsumeBootstrapRejectsMalformedEndpoint(t *testing.T) {
	db, svc, clientID, nodeID := sqliteTunnelNode(t)
	if _, err := db.Exec(`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, tunnel_enabled,
		tunnel_subnet, tunnel_endpoint, tunnel_pubkey, tunnel_listen_port)
		VALUES (2, 'n2', 'http://n2:2019', 1, 1, '100.97.0.0/24', 'n2.example', 'PUB2', 51821)`); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	_, _, token, err := svc.CreateHA(ctx, CreateHAInput{ClientID: clientID, NodeIDs: []int64{nodeID, 2}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{nodeID, 2} {
		if _, err := db.Exec("UPDATE caddy_nodes SET tunnel_endpoint=? WHERE id=?", "bad.example\nother = value", id); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ConsumeBootstrap(ctx, token); err == nil || errors.Is(err, ErrTokenInvalid) {
			t.Fatalf("node %d: want config error, got %v", id, err)
		}
		var pending int
		if err := db.QueryRow("SELECT COUNT(*) FROM customer_wg_peer WHERE status='pending'").Scan(&pending); err != nil || pending != 2 {
			t.Fatalf("pending=%d err=%v", pending, err)
		}
		if _, err := db.Exec("UPDATE caddy_nodes SET tunnel_endpoint=? WHERE id=?", "2001:db8::1", id); err != nil {
			t.Fatal(err)
		}
	}
	res, err := svc.ConsumeBootstrap(ctx, token)
	if err != nil || res.NodeEndpoint != "[2001:db8::1]:51820" || len(res.HAPeers) != 1 || res.HAPeers[0].Endpoint != "[2001:db8::1]:51821" {
		t.Fatalf("retry with repaired endpoints failed: %v", err)
	}
}

func TestTunnelLimitPerClientAndNode(t *testing.T) {
	db, svc, clientID, nodeID := sqliteTunnelNode(t)
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'b@example.com', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 2, 'b')`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, tunnel_enabled, tunnel_subnet)
		 VALUES (2, 'n2', 'http://n2:2019', 1, 1, '100.97.0.0/24')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	setLimit := func(value string) {
		t.Helper()
		if _, err := db.Exec(store.UpsertSettingSQL(), TunnelLimitSetting, value, 0); err != nil {
			t.Fatal(err)
		}
	}
	setLimit("1")
	in := CreateInput{ClientID: clientID, NodeID: 2}
	peer, _, err := svc.Create(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Create(ctx, in); !errors.Is(err, ErrTunnelLimit) {
		t.Fatalf("pending peer: got %v", err)
	}
	if err := svc.Revoke(ctx, peer.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := svc.CreateHA(ctx, CreateHAInput{ClientID: clientID, NodeIDs: []int64{nodeID, 2}}); !errors.Is(err, ErrTunnelLimit) {
		t.Fatalf("revoked HA slot: got %v", err)
	}
	other, _, err := svc.Create(ctx, CreateInput{ClientID: clientID, NodeID: nodeID})
	if err != nil || other.AssignedIP != "100.96.0.2" {
		t.Fatalf("first node after failed HA: ip=%s err=%v", other.AssignedIP, err)
	}
	if _, _, err := svc.Create(ctx, CreateInput{ClientID: 2, NodeID: 2}); err != nil {
		t.Fatalf("second client: %v", err)
	}
	setLimit("0")
	_, token, err := svc.Create(ctx, CreateInput{ClientID: clientID, NodeID: nodeID})
	if err != nil {
		t.Fatalf("unlimited: %v", err)
	}
	setLimit("1")
	if _, err := svc.ConsumeBootstrap(ctx, token); err != nil {
		t.Fatalf("existing peer above limit: %v", err)
	}
}

func TestConcurrentTunnelLimit(t *testing.T) {
	db, svc, clientID, nodeID := sqliteTunnelNode(t)
	if _, err := db.Exec(store.UpsertSettingSQL(), TunnelLimitSetting, "1", 0); err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, _, err := svc.Create(t.Context(), CreateInput{ClientID: clientID, NodeID: nodeID})
			results <- err
		}()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	if a != nil || !errors.Is(b, ErrTunnelLimit) {
		t.Fatalf("want one success and one limit error, got %v, %v", a, b)
	}
}

func TestTunnelPoolWrapsAfterDeletion(t *testing.T) {
	db, svc, clientID, nodeID := sqliteTunnelNode(t)
	if _, err := db.Exec(`UPDATE caddy_nodes SET tunnel_subnet='100.96.0.0/29' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	in := CreateInput{ClientID: clientID, NodeID: nodeID}
	for range 5 {
		if _, _, err := svc.Create(t.Context(), in); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := svc.Create(t.Context(), in); err == nil {
		t.Fatal("expected a full subnet")
	}
	if _, err := db.Exec(`DELETE FROM customer_wg_peer WHERE assigned_ip='100.96.0.4'`); err != nil {
		t.Fatal(err)
	}
	p, _, err := svc.Create(t.Context(), in)
	if err != nil || p.AssignedIP != "100.96.0.4" {
		t.Fatalf("reused address=%q err=%v", p.AssignedIP, err)
	}
}

func TestTunnelLimitDefaultAndLongOccupiedRange(t *testing.T) {
	db, svc, clientID, nodeID := sqliteTunnelNode(t)
	if _, err := db.Exec("UPDATE caddy_nodes SET tunnel_subnet='100.96.0.0/16' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`WITH RECURSIVE offsets(n) AS (
		SELECT 2 UNION ALL SELECT n+1 FROM offsets WHERE n<2047
	) INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip)
	SELECT 1, 1, 'existing', printf('100.96.%d.%d', n/256, n%256)
	FROM offsets WHERE n%256 BETWEEN 2 AND 254`); err != nil {
		t.Fatal(err)
	}
	in := CreateInput{ClientID: clientID, NodeID: nodeID}
	if _, _, err := svc.Create(t.Context(), in); !errors.Is(err, ErrTunnelLimit) {
		t.Fatalf("absent setting: %v", err)
	}
	if _, err := db.Exec(store.UpsertSettingSQL(), TunnelLimitSetting, "0", 0); err != nil {
		t.Fatal(err)
	}
	p, _, err := svc.Create(t.Context(), in)
	if err != nil || p.AssignedIP != "100.96.8.2" {
		t.Fatalf("after occupied range: address=%q err=%v", p.AssignedIP, err)
	}
}
