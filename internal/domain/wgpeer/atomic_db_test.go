package wgpeer

import (
	"context"
	"errors"
	"testing"
)

// A node failing mid-group must roll back earlier peers and their addresses.
func TestCreateHARollsBackOnLaterNodeFailure(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()
	ctx := context.Background()
	clientID := insertTestClient(t, db, ctx)
	good := insertTunnelNode(t, db, ctx, "100.96.44.0/24", 1)
	bad := insertTunnelNode(t, db, ctx, "not-a-cidr", 1)

	if _, _, _, err := newTestSvc(db).CreateHA(ctx, CreateHAInput{ClientID: clientID, NodeIDs: []int64{good, bad}, Name: "ha"}); err == nil {
		t.Fatal("create ha: want error for malformed subnet")
	}
	var peers, next int
	if err := db.QueryRow("SELECT COUNT(*) FROM customer_wg_peer WHERE node_id=?", good).Scan(&peers); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT tunnel_next_octet FROM caddy_nodes WHERE id=?", good).Scan(&next); err != nil {
		t.Fatal(err)
	}
	if peers != 0 || next != 2 {
		t.Fatalf("partial group left behind: peers=%d next_octet=%d", peers, next)
	}
}

// A config build failure must leave the token usable; only success consumes it.
func TestConsumeBootstrapKeepsTokenOnFailure(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()
	ctx := context.Background()
	clientID := insertTestClient(t, db, ctx)
	nodeID := insertTunnelNode(t, db, ctx, "100.96.45.0/24", 1)
	svc := newTestSvc(db)
	peer, token, err := svc.Create(ctx, CreateInput{ClientID: clientID, NodeID: nodeID, Name: "t"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	good := peerPSK(t, db, peer.ID)
	if _, err := db.Exec("UPDATE customer_wg_peer SET psk_enc='garbage' WHERE id=?", peer.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConsumeBootstrap(ctx, token); err == nil || errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("broken psk: want build error, got %v", err)
	}
	if _, err := db.Exec("UPDATE customer_wg_peer SET psk_enc=? WHERE id=?", good, peer.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConsumeBootstrap(ctx, token); err != nil {
		t.Fatalf("retry after fix: %v", err)
	}
	if _, err := svc.ConsumeBootstrap(ctx, token); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("second consume: want ErrTokenInvalid, got %v", err)
	}
}

func TestConsumeBootstrapRefusesDisabledTunnel(t *testing.T) {
	db := openTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	clientID := insertTestClient(t, db, ctx)
	primary := insertTunnelNode(t, db, ctx, "100.96.54.0/24", 1)
	sibling := insertTunnelNode(t, db, ctx, "100.96.55.0/24", 1)
	svc := newTestSvc(db)
	groupID, _, token, err := svc.CreateHA(ctx, CreateHAInput{ClientID: clientID, NodeIDs: []int64{primary, sibling}, Name: "ha"})
	if err != nil {
		t.Fatal(err)
	}
	for _, nodeID := range []int64{primary, sibling} {
		if _, err := db.Exec("UPDATE caddy_nodes SET tunnel_enabled=0 WHERE id=?", nodeID); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ConsumeBootstrap(ctx, token); !errors.Is(err, ErrTokenInvalid) {
			t.Fatalf("redeem with node %d disabled: want ErrTokenInvalid, got %v", nodeID, err)
		}
		var pending int
		if err := db.QueryRow("SELECT COUNT(*) FROM customer_wg_peer WHERE peer_group_id=? AND status='pending'", groupID).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if pending != 2 {
			t.Fatalf("denied redemption left %d pending peers, want 2", pending)
		}
		if _, err := db.Exec("UPDATE caddy_nodes SET tunnel_enabled=1 WHERE id=?", nodeID); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := svc.ConsumeBootstrap(ctx, token)
	if err != nil || len(cfg.HAPeers) != 1 {
		t.Fatalf("redeem after re-enable: got %d siblings, err %v", len(cfg.HAPeers), err)
	}
	if _, err := svc.ConsumeBootstrap(ctx, token); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("second successful redemption must be denied: %v", err)
	}
}
