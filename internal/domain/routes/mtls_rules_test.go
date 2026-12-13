package routes

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/mtls"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

func TestMTLSFirstPathRuleDeployment(t *testing.T) {
	ctx := context.Background()
	db := newPushTestDB(t)
	newNode := func() (string, <-chan string) {
		loads := make(chan string, 2)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/load" {
				http.NotFound(w, r)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read failed", http.StatusBadRequest)
				return
			}
			loads <- string(body)
		}))
		t.Cleanup(srv.Close)
		return srv.URL, loads
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	scanID := func(query string) int64 {
		t.Helper()
		var id int64
		if err := db.QueryRow(query).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}

	anchorURL, anchorLoads := newNode()
	peerURL, peerLoads := newNode()
	anchor := seedNodeAndRoute(t, db, anchorURL, "secure.example")
	exec(`INSERT INTO caddy_nodes (name, api_url, public_hostname, node_group_id, is_enabled, health_status, approved_at)
	       VALUES ('edge2', ?, 'edge2.example', 1, 1, 'healthy', CURRENT_TIMESTAMP)`, peerURL)
	peer := scanID(`SELECT id FROM caddy_nodes WHERE name = 'edge2'`)
	routeID := scanID(`SELECT id FROM routes WHERE domain = 'secure.example'`)
	exec(`INSERT INTO route_node_assignments (route_id, node_id) VALUES (?, ?), (?, ?)`, routeID, anchor, routeID, peer)

	identity := func(s string) (string, error) { return s, nil }
	ms := &mtls.Service{DB: func() *sql.DB { return db }, Encrypt: identity, Decrypt: identity}
	ca, err := ms.CreateCA(ctx, mtls.CreateCAInput{Name: "test CA"})
	if err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE routes SET ssl_enabled = 1, require_client_cert = 1, mtls_ca_id = ? WHERE id = ?`, ca, routeID)
	exec(`INSERT INTO mtls_roles (ca_id, name) VALUES (?, 'ops')`, ca)
	role := scanID(`SELECT id FROM mtls_roles WHERE name = 'ops'`)

	svc := outboxSvc(db)
	// A failure on the peer marker must roll back the rule and the anchor marker.
	exec(fmt.Sprintf(`CREATE TRIGGER fail_peer_push BEFORE INSERT ON node_push_pending
		WHEN NEW.node_id = %d BEGIN SELECT RAISE(ABORT, 'cannot queue peer'); END`, peer))
	if err := svc.CreateMTLSPathRule(ctx, routeID, "/ops/*", role); err == nil {
		t.Fatal("saved rule despite failing to queue a peer")
	}
	for _, table := range []string{"mtls_path_rules", "node_push_pending"} {
		if n := scanID("SELECT COUNT(*) FROM " + table); n != 0 {
			t.Fatalf("%s has %d rows after rollback", table, n)
		}
	}
	exec(`DROP TRIGGER fail_peer_push`)
	if err := svc.CreateMTLSPathRule(ctx, routeID, "/ops/*", role); err != nil {
		t.Fatal(err)
	}

	// Drain from a fresh service to verify the queued work survives loss of the
	// original process and that both nodes receive their own authenticated check.
	restarted := outboxSvc(db)
	restarted.AskURL = "http://app:8080/internal/ask"
	restarted.MTLSRBACKey = []byte("test-key")
	makeDue(t, db)
	restarted.DrainPendingPushes(ctx)
	for id, loads := range map[int64]<-chan string{anchor: anchorLoads, peer: peerLoads} {
		select {
		case got := <-loads:
			if !strings.Contains(got, fmt.Sprintf("/internal/mtls-rbac/%d", routeID)) ||
				!strings.Contains(got, security.MTLSRBACToken(restarted.MTLSRBACKey, id, routeID)) {
				t.Errorf("node %d did not receive its authenticated RBAC check", id)
			}
		default:
			t.Errorf("no config pushed to node %d", id)
		}
		if _, pending := readPending(t, db, id); pending {
			t.Errorf("node %d still has a pending push after /load", id)
		}
	}
}
