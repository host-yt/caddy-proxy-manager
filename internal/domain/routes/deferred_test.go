package routes

import (
	"context"
	"log/slog"
	"slices"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
)

// A route whose required SSO or DNS tunnel peer lives on another node must not compile
// here (it would reach the IdP / resolve names over public DNS); the copy on a
// node that holds the peer, and a route with no such peer, stay.
func TestBuildSkipsRouteWithoutLocalSSODNSPeer(t *testing.T) {
	db := lifecycleDB(t)
	for _, q := range []string{
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES (2, 'edge2', 'http://127.0.0.1:1', 1, 1)`,
		`INSERT INTO customer_wg_peer (id, client_id, node_id, name, pubkey, assigned_ip, status) VALUES
		   (1, 1, 1, 'here', 'pk-1', '100.96.0.5', 'active'), (2, 1, 2, 'there', 'pk-2', '100.96.0.6', 'active')`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme, ssl_enabled, status, kind, domain_verified)
		   VALUES (30, 1, 1, 'sso-local.example', 10001, 'http', 0, 'active', 'proxy', 1),
		          (31, 1, 1, 'sso-remote.example', 10002, 'http', 0, 'active', 'proxy', 1),
		          (32, 1, 1, 'dns-remote.example', 10003, 'http', 0, 'active', 'proxy', 1),
		          (33, 1, 1, 'dns-unused.example', 10004, 'http', 0, 'active', 'proxy', 1)`,
		`UPDATE routes SET sso_provider_url = 'https://idp.example', sso_via_wg_peer_id = 1 WHERE id = 30`,
		`UPDATE routes SET sso_provider_url = 'https://idp.example', sso_via_wg_peer_id = 2 WHERE id = 31`,
		`UPDATE routes SET backend_resolve_node_side = 1, dns_resolver_via_wg_peer_id = 2 WHERE id = 32`,
		`UPDATE routes SET dns_resolver_via_wg_peer_id = 2 WHERE id = 33`,
		`INSERT INTO route_upstreams (route_id, host, port, enabled) VALUES
		   (31, '10.0.0.8', 80, 1), (32, '10.0.0.8', 80, 0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	_, ids, err := svc.buildRoutesForNode(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(ids, 31) || slices.Contains(ids, 32) {
		t.Errorf("route with a peer on another node compiled (%v)", ids)
	}
	if !slices.Contains(ids, 30) || !slices.Contains(ids, 33) {
		t.Errorf("route with a local peer, or one that never resolves, dropped (%v)", ids)
	}
	if _, err := db.Exec(`UPDATE routes SET backend_ip_override = 'app.internal' WHERE id = 32`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE route_upstreams SET enabled = 1 WHERE route_id = 32"); err != nil {
		t.Fatal(err)
	}
	built, ids, err := svc.buildRoutesForNode(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	r := pickWP1(t, built, ids, 32)
	if r.TargetRejected || len(r.Upstreams) != 1 || r.Upstreams[0].Host != "10.0.0.8" ||
		r.DNSResolverViaWGPeerIP != "" || r.DNSResolverIP != "" || r.BackendResolver != "" {
		t.Fatal("live pool lost to its unused DNS peer")
	}
	if _, err := db.Exec("UPDATE route_upstreams SET host = '127.0.0.1' WHERE route_id = 32"); err != nil {
		t.Fatal(err)
	}
	if _, ids, err := svc.buildRoutesForNode(t.Context(), 1); err != nil || slices.Contains(ids, 32) {
		t.Fatalf("rejected pool allowed fallback without the DNS peer: ids=%v err=%v", ids, err)
	}
}

// The quarantine verdict belongs to the config that was rendered: a stream
// edited (revision bumped) since then is not parked.
func TestQuarantineStreamIsCompareAndSet(t *testing.T) {
	db := lifecycleDB(t)
	for _, q := range []string{
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES (2, 'edge2', 'http://127.0.0.1:1', 1, 1)`,
		`INSERT INTO stream_routes (id, service_id, caddy_node_id, protocol, listen_port, upstream_port, status)
		   VALUES (1, 1, 2, 'tcp', 25565, 25565, 'active'), (2, 1, 2, 'tcp', 25566, 25566, 'active')`,
		`UPDATE stream_routes SET revision = 3 WHERE id = 2`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	ctx := context.Background()
	// Row 1 unchanged since render (revision 0); row 2 edited after render (rendered at 2, now 3).
	svc.quarantineStream(ctx, caddyapi.StreamRoute{ID: 1, Revision: 0}, context.Canceled)
	svc.quarantineStream(ctx, caddyapi.StreamRoute{ID: 2, Revision: 2}, context.Canceled)
	for id, want := range map[int]bool{1: true, 2: false} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM stream_routes WHERE id = ? AND quarantined_at IS NOT NULL`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if (n == 1) != want {
			t.Errorf("stream %d quarantined = %v, want %v", id, n == 1, want)
		}
	}
}
