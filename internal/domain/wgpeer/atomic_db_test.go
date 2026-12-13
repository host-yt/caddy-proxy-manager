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

func TestRotationPreservesRevocation(t *testing.T) {
	for _, tc := range []struct {
		name string
		ha   bool
	}{{name: "standalone"}, {name: "HA", ha: true}} {
		t.Run(tc.name, func(t *testing.T) {
			db := openTestDB(t)
			t.Cleanup(func() { _ = db.Close() })
			ctx := context.Background()
			svc := newTestSvc(db)
			clientID := insertTestClient(t, db, ctx)
			nodeID := insertTunnelNode(t, db, ctx, "100.96.56.0/24", 1)

			var primary, sibling Peer
			var token string
			var err error
			if tc.ha {
				otherNode := insertTunnelNode(t, db, ctx, "100.96.57.0/24", 1)
				var peers []Peer
				_, peers, token, err = svc.CreateHA(ctx, CreateHAInput{ClientID: clientID, NodeIDs: []int64{nodeID, otherNode}, Name: "ha"})
				if err == nil {
					primary, sibling = peers[0], peers[1]
				}
			} else {
				primary, token, err = svc.Create(ctx, CreateInput{ClientID: clientID, NodeID: nodeID, Name: "single"})
			}
			if err != nil {
				t.Fatalf("create: %v", err)
			}
			if got, err := svc.RotateActiveKey(ctx, primary.ID); !errors.Is(err, ErrPeerNotRotatable) || got != "" {
				t.Fatalf("scheduled rotation of pending peer: issued token=%t, err=%v", got != "", err)
			}
			// Represent the status at candidate selection while keeping a valid
			// unused bootstrap token, as can exist after an admin reissue.
			if _, err := db.Exec("UPDATE customer_wg_peer SET status='active' WHERE id IN (?, ?)", primary.ID, sibling.ID); err != nil {
				t.Fatal(err)
			}
			if err := svc.Revoke(ctx, primary.ID); err != nil {
				t.Fatalf("revoke: %v", err)
			}
			for _, rotate := range []func(context.Context, int64) (string, error){svc.RotateActiveKey, svc.RotateKey} {
				if got, err := rotate(ctx, primary.ID); !errors.Is(err, ErrPeerNotRotatable) || got != "" {
					t.Fatalf("rotation of revoked peer: issued token=%t, err=%v", got != "", err)
				}
			}
			if tc.ha {
				if peerPubkey(t, db, sibling.ID) != sibling.Pubkey {
					t.Fatal("rotation through revoked primary changed the live sibling")
				}
				if _, err := svc.RotateActiveKey(ctx, sibling.ID); err != nil {
					t.Fatalf("rotate active sibling: %v", err)
				}
				if peerPubkey(t, db, sibling.ID) == sibling.Pubkey {
					t.Fatal("live sibling did not rotate")
				}
			}
			var status string
			var tokenCount int
			if err := db.QueryRow("SELECT status FROM customer_wg_peer WHERE id=?", primary.ID).Scan(&status); err != nil {
				t.Fatal(err)
			}
			if status != "revoked" || peerPubkey(t, db, primary.ID) != primary.Pubkey {
				t.Fatal("rotation modified the revoked peer")
			}
			if err := db.QueryRow("SELECT COUNT(*) FROM customer_wg_bootstrap WHERE peer_id=?", primary.ID).Scan(&tokenCount); err != nil {
				t.Fatal(err)
			}
			if tokenCount != 1 {
				t.Fatalf("revoked peer has %d bootstrap tokens, want only the original", tokenCount)
			}
			if _, err := svc.ConsumeBootstrap(ctx, token); !errors.Is(err, ErrTokenInvalid) {
				t.Fatalf("redeem revoked peer's token: want ErrTokenInvalid, got %v", err)
			}
		})
	}
}
