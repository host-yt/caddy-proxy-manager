package routes

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

// A cached DNS answer can outlive the peer allocation it was checked against.
func TestBuildTunnelOwnerRechecksPinnedOverride(t *testing.T) {
	db := lifecycleDB(t)
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`UPDATE routes SET backend_ip_override = 'leased.example' WHERE id = 10`); err != nil {
		t.Fatal(err)
	}
	resetPinCache()
	prev := pinResolve
	t.Cleanup(func() {
		pinResolve = prev
		resetPinCache()
	})
	pinResolve = func(context.Context, *streamguard.InfraTargets, string, int) (string, error) {
		return "100.96.0.7", nil
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	for _, tc := range []struct {
		sql     string
		allowed bool
	}{
		{`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip, status)
		  VALUES (1, 1, 'leased', '100.96.0.7', 'active')`, true},
		{`UPDATE customer_wg_peer SET client_id = 2 WHERE node_id = 1`, false},
		{`UPDATE customer_wg_peer SET client_id = 1 WHERE node_id = 1`, true},
	} {
		if _, err := db.Exec(tc.sql); err != nil {
			t.Fatal(err)
		}
		built, ids, err := svc.buildRoutesForNode(context.Background(), 1)
		if err != nil {
			t.Fatal(err)
		}
		_, ids = served(t, built, ids)
		if slices.Contains(ids, 10) != tc.allowed {
			t.Errorf("after %s: serving %v, want allowed=%v", tc.sql, ids, tc.allowed)
		}
	}
}

// A safe pool or override replaces an unused service address.
func TestBuildSkipsForeignTunnelBackend(t *testing.T) {
	db := lifecycleDB(t) // service 1 (client 1) with routes 10 active, 11 disabled, 12 pending
	for _, q := range []string{
		`UPDATE plans SET kind = 'npm' WHERE id = 1`,
		`INSERT INTO customer_wg_peer (client_id, node_id, name, pubkey, assigned_ip, status) VALUES
		   (2, 1, 'foreign', 'pk-f', '100.96.0.3', 'active'), (1, 1, 'own', 'pk-o', '100.96.0.4', 'active')`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id, status)
		   VALUES (2, 1, 'own', '100.96.0.4', 10000, 20000, 1, 1, 'active')`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme, ssl_enabled, status, kind, domain_verified)
		   VALUES (20, 2, 1, 'own.example', 10001, 'http', 0, 'active', 'proxy', 1),
		          (21, 1, 1, 'override.example', 10002, 'http', 0, 'active', 'proxy', 1),
		          (22, 1, 1, 'pool.example', 10003, 'http', 0, 'active', 'proxy', 1),
		          (23, 1, 1, 'foreign-pool.example', 10004, 'http', 0, 'active', 'proxy', 1),
		          (24, 1, 1, 'disabled-pool.example', 10005, 'http', 0, 'active', 'proxy', 1)`,
		`UPDATE routes SET backend_ip_override = '10.0.0.8' WHERE id = 21`,
		`INSERT INTO route_upstreams (route_id, host, port, weight, enabled) VALUES
		   (22, '10.0.0.9', 80, 1, 1), (23, '10.0.0.9', 80, 1, 1), (23, '100.96.0.3', 80, 1, 1),
		   (24, '10.0.0.9', 80, 1, 0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	for _, backend := range []string{"100.96.0.3", "::ffff:100.96.0.3"} {
		if _, err := db.Exec(`UPDATE services SET backend_ip = ? WHERE id = 1`, backend); err != nil {
			t.Fatal(err)
		}
		built, ids, err := svc.buildRoutesForNode(context.Background(), 1)
		if err != nil {
			t.Fatal(err)
		}
		if !pickWP1(t, built, ids, 10).TargetRejected || !pickWP1(t, built, ids, 24).TargetRejected {
			t.Error("rejected primary must retain its terminal matcher")
		}
		built, ids = served(t, built, ids)
		if pool := pickWP1(t, built, ids, 23).Upstreams; len(pool) != 1 || pool[0].Host != "10.0.0.9" {
			t.Errorf("mixed pool = %+v", pool)
		}
		if slices.Contains(ids, 10) || slices.Contains(ids, 24) {
			t.Errorf("backend %s: route on another client's tunnel compiled (%v)", backend, ids)
		}
		if !slices.Contains(ids, 20) || !slices.Contains(ids, 21) || !slices.Contains(ids, 22) {
			t.Errorf("backend %s: own-tunnel, overridden or pooled route dropped (%v)", backend, ids)
		}
	}
	foreign, err := ServiceBackendIsForeignTunnel(context.Background(), db, 1, 1, "::ffff:100.96.0.3")
	if err != nil || !foreign {
		t.Errorf("save-time check = %v %v, want foreign", foreign, err)
	}
	if own, err := ServiceBackendIsForeignTunnel(context.Background(), db, 1, 1, "100.96.0.4"); err != nil || own {
		t.Errorf("own tunnel flagged foreign: %v %v", own, err)
	}
}

func TestServiceTunnelOwnerCoversPlacementsAndDNS(t *testing.T) {
	db := lifecycleDB(t)
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`INSERT INTO node_groups (id, name) VALUES (2, 'g2')`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id)
		   VALUES (2, 'edge2', 'http://127.0.0.1:2', 2)`,
		`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip, status) VALUES
		   (1, 1, 'own', '100.96.0.3', 'active'), (2, 2, 'other', '100.96.0.3', 'revoked')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	if err := CheckServiceBackend(ctx, db, 1, 0, 1, "100.96.0.3"); err != nil {
		t.Fatalf("unrelated node: %v", err)
	}
	if err := CheckServiceBackend(ctx, db, 0, 2, 1, "100.96.0.3"); !errors.Is(err, ErrForeignTunnel) {
		t.Fatalf("prospective group: %v", err)
	}
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	tunnelLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "mixed.example" {
			t.Fatalf("unexpected lookup of %q", host)
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.8"), netip.MustParseAddr("::ffff:100.96.0.3")}, nil
	}
	for _, tc := range []struct {
		sql     string
		foreign bool
	}{
		{`INSERT INTO route_node_assignments (route_id, node_id) VALUES (10, 2)`, true},
		{`DELETE FROM route_node_assignments WHERE route_id = 10`, false},
		{`INSERT INTO stream_routes (service_id, caddy_node_id, listen_port, upstream_port) VALUES (1, 2, 10010, 80)`, true},
	} {
		if _, err := db.Exec(tc.sql); err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{
			"100.96.0.3", " [::ffff:6460:3] ", "::ffff:100.96.0.3%eth0", "100.96.0.3.",
			"0x64600003", "0144.0140.0.3", "100.96.3", "1684013059", "mixed.example",
		} {
			foreign, err := ServiceBackendIsForeignTunnel(ctx, db, 1, 1, host)
			if err != nil || foreign != tc.foreign {
				t.Errorf("after %s: %q foreign=%v, err=%v", tc.sql, host, foreign, err)
			}
		}
	}
}

func TestBuildTunnelOwnerChecksEveryDial(t *testing.T) {
	db := lifecycleDB(t)
	for _, q := range []string{
		`INSERT INTO customer_wg_peer (id, client_id, node_id, name, assigned_ip, status) VALUES
		   (1, 1, 1, 'own', '100.96.0.4', 'active'), (2, 2, 1, 'other', '100.96.0.3', 'active')`,
		`INSERT INTO route_upstreams (route_id, host, port, weight, enabled) VALUES
		   (10, '100.96.0.3', 80, 1, 1), (10, '100.96.0.4', 80, 1, 1)`,
		`INSERT INTO route_location_rules (route_id, path_glob, upstream_host, upstream_port)
		   VALUES (10, '/private/*', '::ffff:100.96.0.3', 80)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	ctx := context.Background()
	built, ids, err := svc.buildRoutesForNode(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	r := pickWP1(t, built, ids, 10)
	if r.TargetRejected || len(r.Upstreams) != 1 || r.Upstreams[0].Host != "100.96.0.4" {
		t.Fatalf("safe primary and pool member: %+v", r.Upstreams)
	}
	if len(r.LocationRules) != 1 || r.LocationRules[0].Action != "block" || r.LocationRules[0].Path != "/private/*" {
		t.Fatalf("path must remain blocked: %+v", r.LocationRules)
	}
	if _, err := db.Exec("DELETE FROM route_upstreams WHERE route_id = 10"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE services SET backend_ip = '100.96.0.3' WHERE id = 1`,
		`UPDATE routes SET via_wg_peer_id = 1, backend_ip_override = '100.96.0.3' WHERE id = 10`,
		`UPDATE routes SET backend_ip_override = '100.96.0.4', sso_provider_url = 'https://100.96.0.3' WHERE id = 10`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
		built, ids, err := svc.buildRoutesForNode(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		if !pickWP1(t, built, ids, 10).TargetRejected {
			t.Errorf("expected a terminal refusal after %s", q)
		}
	}
}

func TestBuildStreamTunnelOwnerChecksEffectiveTargets(t *testing.T) {
	db := lifecycleDB(t)
	for _, q := range []string{
		`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip, status) VALUES
		   (1, 1, 'own', '100.96.0.4', 'active'), (2, 1, 'other', '100.96.0.3', 'active')`,
		`UPDATE services SET backend_ip = '100.96.0.3' WHERE id = 1`,
		`INSERT INTO stream_routes (id, service_id, caddy_node_id, listen_port, upstream_port, backend_ip_override) VALUES
		   (1, 1, 1, 10001, 80, NULL), (2, 1, 1, 10002, 80, '100.96.0.4'),
		   (3, 1, 1, 10003, 80, NULL), (4, 1, 1, 10004, 80, '::ffff:100.96.0.3')`,
		`INSERT INTO stream_upstreams (stream_route_id, address) VALUES
		   (2, '[::ffff:100.96.0.3]:80'), (3, '100.96.0.4:80')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	streams, err := svc.buildStreamsForNode(context.Background(), 1)
	if err != nil || len(streams) != 1 || streams[0].ID != 3 {
		t.Fatalf("want only the safe pool, got %+v, err %v", streams, err)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM stream_routes WHERE quarantined_at IS NOT NULL").Scan(&n); err != nil || n != 3 {
		t.Fatalf("quarantines = %d, err %v", n, err)
	}
}

func TestBuildTunnelOwnerChecksDynamicResolverBeforePool(t *testing.T) {
	db := lifecycleDB(t)
	for _, q := range []string{
		`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip, status)
		   VALUES (2, 1, 'other', '100.96.0.3', 'active')`,
		`UPDATE routes SET backend_ip_override = 'dynamic.example', backend_resolve_node_side = 1,
		   dns_resolver_ip = '100.96.0.3' WHERE id = 10`,
		`INSERT INTO route_upstreams (route_id, host, port, weight, enabled) VALUES (10, '10.0.0.9', 80, 1, 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	answer := netip.MustParseAddr("10.0.0.8")
	tunnelLookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{answer}, nil
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	rejected := func() bool {
		t.Helper()
		built, ids, err := svc.buildRoutesForNode(t.Context(), 1)
		if err != nil {
			t.Fatal(err)
		}
		return pickWP1(t, built, ids, 10).TargetRejected
	}
	if !rejected() {
		t.Fatal("foreign resolver accepted")
	}
	if _, err := db.Exec("UPDATE routes SET dns_resolver_ip = '10.0.0.53' WHERE id = 10"); err != nil {
		t.Fatal(err)
	}
	if rejected() {
		t.Fatal("safe resolver rejected")
	}
	answer = netip.MustParseAddr("100.96.0.3")
	if !rejected() {
		t.Fatal("foreign dynamic backend accepted")
	}
}

func TestCreateTunnelOwnerRetriesChangedService(t *testing.T) {
	db := newPushTestDB(t)
	node := seedCapacityFixture(t, db, 10)
	if _, err := db.Exec(`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip, status)
		VALUES (1, ?, 'own', '100.96.0.4', 'active')`, node); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE services SET backend_ip = 'backend.example' WHERE id = 1"); err != nil {
		t.Fatal(err)
	}
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	tunnelLookup = func(ctx context.Context, _ string) ([]netip.Addr, error) {
		// A service edit completes while the panel resolves the old name.
		if _, err := db.ExecContext(ctx, "UPDATE services SET backend_ip = '100.96.0.4' WHERE id = 1"); err != nil {
			t.Fatal(err)
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.8")}, nil
	}
	svc := newMTLSCreateSvc(t, db)
	in := CreateInput{ServiceID: 1, UpstreamPort: 10008, Domain: "held.example", Disabled: true}
	if _, err := svc.Create(t.Context(), 0, in); !errors.Is(err, ErrServiceChanged) {
		t.Fatalf("changed service: %v", err)
	}
	if _, err := svc.Create(t.Context(), 0, in); err != nil {
		t.Fatalf("retry with own peer: %v", err)
	}
}
