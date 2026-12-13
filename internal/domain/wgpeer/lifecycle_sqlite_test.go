package wgpeer

import (
	"context"
	"database/sql"
	"errors"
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
