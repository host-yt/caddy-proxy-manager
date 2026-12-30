package routes

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

func TestBuildSharesDNSAnswersButChecksEachOwner(t *testing.T) {
	resetPinCache()
	prev := tunnelLookup
	t.Cleanup(func() {
		tunnelLookup = prev
		resetPinCache()
	})
	peer := netip.MustParseAddr("100.96.0.7")
	var mu sync.Mutex
	calls := map[string]int{}
	tunnelLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		calls[host]++
		mu.Unlock()
		if host == "missing.example" {
			return nil, context.DeadlineExceeded
		}
		return []netip.Addr{peer}, nil
	}
	built := []caddyapi.Route{
		{UpstreamIP: "shared.example", UpstreamPort: 80, ResolveNodeSide: true},
		{UpstreamIP: "shared.example", UpstreamPort: 443},
		{UpstreamIP: "missing.example", UpstreamPort: 80, ResolveNodeSide: true},
		{UpstreamIP: "missing.example", UpstreamPort: 443},
	}
	svc := &Service{}
	for build := 1; build <= 2; build++ {
		out, _, drops, err := screenOwnedHTTPSet(t.Context(), streamguard.New(), built, []int64{1, 2, 3, 4},
			svc.pinHTTPTarget, &tunnelOwners{peers: map[netip.Addr]int64{peer: 1}}, map[int64]int64{1: 1, 2: 2, 3: 1, 4: 2})
		if err != nil {
			t.Fatal(err)
		}
		if len(drops) != 2 || !errors.Is(drops[0].cause, ErrForeignTunnel) || !errors.Is(drops[1].cause, streamguard.ErrUnresolved) ||
			out[0].TargetRejected || !out[1].TargetRejected || out[2].TargetRejected || !out[3].TargetRejected {
			t.Fatalf("build %d: unexpected decisions: %+v", build, drops)
		}
		if calls["shared.example"] != build || calls["missing.example"] != build {
			t.Fatalf("build %d: lookups = %v", build, calls)
		}
	}
}

func TestBuildSlowNamesDoNotStarveBackendOrSSO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetPinCache()
		prev := tunnelLookup
		t.Cleanup(func() {
			tunnelLookup = prev
			resetPinCache()
		})
		tunnelLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "app.example":
				return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
			case "sso.example":
				return []netip.Addr{netip.MustParseAddr("10.0.0.6")}, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		built := []caddyapi.Route{
			{UpstreamIP: "slow-a.example", UpstreamPort: 80},
			{UpstreamIP: "slow-b.example", UpstreamPort: 80},
			{UpstreamIP: "app.example", UpstreamPort: 80, SSOProviderURL: "https://sso.example"},
		}
		start := time.Now()
		svc := &Service{}
		out, ids, drops, err := screenOwnedHTTPSet(t.Context(), streamguard.New(), built, []int64{1, 2, 3},
			svc.pinHTTPTarget, nil, nil)
		if err != nil || time.Since(start) != pinLookupTimeout {
			t.Fatalf("screen took %v, err=%v", time.Since(start), err)
		}
		if !slices.Equal(ids, []int64{1, 2, 3}) || len(drops) != 2 || !out[0].TargetRejected || !out[1].TargetRejected ||
			out[2].TargetRejected || out[2].UpstreamIP != "10.0.0.5" || out[2].SSOResolver != "10.0.0.6" {
			t.Fatalf("expected only the two slow names to fail: ids=%v drops=%+v", ids, drops)
		}
	})
}

func TestBuildSlowPoolAndLocationsShareWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetPinCache()
		prev := tunnelLookup
		t.Cleanup(func() {
			tunnelLookup = prev
			resetPinCache()
		})
		tunnelLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			if host == "good.example" {
				return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		built := []caddyapi.Route{
			{UpstreamIP: "10.0.0.1", UpstreamPort: 80,
				Upstreams: []caddyapi.Upstream{
					{Host: "slow-a.example", Port: 80}, {Host: "good.example", Port: 80},
					{Host: "slow-b.example", Port: 80}, {Host: "10.0.0.6", Port: 80},
				},
				LocationRules: []caddyapi.LocationRule{
					{Path: "/slow", UpstreamHost: "slow-c.example", UpstreamPort: 80},
					{Path: "/fast", Action: "proxy", UpstreamHost: "good.example", UpstreamPort: 81},
				}},
			{UpstreamIP: "good.example", UpstreamPort: 443},
		}
		start := time.Now()
		out, ids, drops, err := screenOwnedHTTPSet(t.Context(), streamguard.New(), built, []int64{1, 2},
			(&Service{}).pinHTTPTarget, nil, nil)
		if err != nil || time.Since(start) != pinLookupTimeout || !slices.Equal(ids, []int64{1, 2}) {
			t.Fatalf("screen took %v, ids=%v err=%v", time.Since(start), ids, err)
		}
		if len(drops) != 3 || drops[0].part != "upstream" || drops[1].part != "upstream" || drops[2].part != "location rule" {
			t.Fatalf("unexpected drops: %+v", drops)
		}
		r := out[0]
		if r.TargetRejected || len(r.Upstreams) != 2 || r.Upstreams[0].Host != "10.0.0.5" || r.Upstreams[1].Host != "10.0.0.6" ||
			len(r.LocationRules) != 2 || r.LocationRules[0].Action != "block" || r.LocationRules[1].UpstreamHost != "10.0.0.5" ||
			out[1].TargetRejected || out[1].UpstreamIP != "10.0.0.5" {
			t.Fatal("timeouts affected healthy targets or changed their order")
		}
	})
}

func TestBuildDNSBudgetOnlyStopsLookups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetPinCache()
		t.Cleanup(resetPinCache)
		prev := tunnelLookup
		t.Cleanup(func() { tunnelLookup = prev })
		var mu sync.Mutex
		active, peak := 0, 0
		tunnelLookup = func(ctx context.Context, _ string) ([]netip.Addr, error) {
			mu.Lock()
			active++
			peak = max(peak, active)
			mu.Unlock()
			<-ctx.Done()
			mu.Lock()
			active--
			mu.Unlock()
			return nil, ctx.Err()
		}
		built := make([]caddyapi.Route, 0, 3*buildDNSWorkers+3)
		for i := range 3 * buildDNSWorkers {
			built = append(built, caddyapi.Route{
				UpstreamIP: fmt.Sprintf("slow-%d.example", i), UpstreamPort: 443,
			})
		}
		built = append(built, caddyapi.Route{UpstreamIP: "uncached.example", UpstreamPort: 80},
			caddyapi.Route{UpstreamIP: "unchecked.example", UpstreamPort: 80, ResolveNodeSide: true},
			caddyapi.Route{UpstreamIP: "10.0.0.8", UpstreamPort: 80})
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		start := time.Now()
		svc := &Service{}
		out, ids, drops, err := screenOwnedHTTPSet(ctx, streamguard.New(), built, nil, svc.pinHTTPTarget,
			&tunnelOwners{peers: map[netip.Addr]int64{netip.MustParseAddr("100.96.0.7"): 2}}, nil)
		if elapsed := time.Since(start); elapsed != buildDNSBudget || ctx.Err() != nil || peak != buildDNSWorkers || active != 0 {
			t.Fatalf("DNS spent %v, peak=%d active=%d, push context: %v", elapsed, peak, active, ctx.Err())
		}
		if err != nil || len(out) != len(built) || len(drops) != len(built)-1 ||
			out[len(out)-1].TargetRejected || out[len(out)-1].UpstreamIP != "10.0.0.8" {
			t.Fatalf("budget expired: routes=%d ids=%v drops=%v err=%v", len(out), ids, drops, err)
		}
		for i, drop := range drops {
			if !out[i].TargetRejected || !errors.Is(drop.cause, streamguard.ErrUnresolved) {
				t.Fatalf("unchecked backend %s: %v", out[i].UpstreamIP, drop.cause)
			}
		}
		cancel()
		out, ids, drops, err = screenOwnedHTTPSet(ctx, streamguard.New(), built, nil, svc.pinHTTPTarget, nil, nil)
		if !errors.Is(err, context.Canceled) || out != nil || ids != nil || drops != nil {
			t.Fatalf("cancelled push returned routes=%d ids=%v drops=%v err=%v", len(out), ids, drops, err)
		}
	})
}

func TestMixedHTTPSPoolRechecksAllCachedAnswers(t *testing.T) {
	resetPinCache()
	prev := tunnelLookup
	t.Cleanup(func() {
		tunnelLookup = prev
		resetPinCache()
	})
	peer := netip.MustParseAddr("100.96.0.7")
	var mu sync.Mutex
	calls := 0
	tunnelLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls > 2 {
			return nil, context.DeadlineExceeded
		}
		if host == "a.example" {
			return []netip.Addr{netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("::ffff:100.96.0.7")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.6")}, nil
	}
	svc := &Service{}
	infra := streamguard.New()
	built := []caddyapi.Route{{
		UpstreamIP: "10.0.0.9", UpstreamPort: 443, UpstreamScheme: "https",
		Upstreams: []caddyapi.Upstream{{Host: "a.example", Port: 443}, {Host: "b.example", Port: 443}},
	}}
	check := func(owner int64, wantMembers, wantCalls int) {
		t.Helper()
		out, _, drops, err := screenOwnedHTTPSet(t.Context(), infra, built, []int64{1}, svc.pinHTTPTarget,
			&tunnelOwners{peers: map[netip.Addr]int64{peer: owner}}, map[int64]int64{1: 1})
		if err != nil {
			t.Fatal(err)
		}
		r := out[0]
		if calls != wantCalls || r.TargetRejected || r.PinnedSNI != "" || len(r.Upstreams) != wantMembers ||
			r.Upstreams[wantMembers-1].Host != "b.example" || (wantMembers == 2 && r.Upstreams[0].Host != "a.example") {
			t.Fatalf("calls=%d, members=%+v, drops=%+v", calls, r.Upstreams, drops)
		}
	}
	check(1, 2, 2)
	check(2, 1, 2) // only the non-pinned answer became foreign
	pinnedAddrs.Lock()
	for key, entry := range pinnedAddrs.m {
		entry.at = time.Now().Add(-time.Hour)
		pinnedAddrs.m[key] = entry
	}
	pinnedAddrs.Unlock()
	check(1, 2, 4) // both DNS refreshes failed
	check(2, 1, 6)
	infra.Add(peer.String())
	check(1, 1, 8) // a new deny-set entry also applies during an outage
}

// A cached DNS answer can outlive the peer allocation it was checked against.
func TestBuildTunnelOwnerRechecksPinnedOverride(t *testing.T) {
	db := lifecycleDB(t)
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`UPDATE routes SET backend_ip_override = 'leased.example' WHERE id = 10`); err != nil {
		t.Fatal(err)
	}
	resetPinCache()
	prev := tunnelLookup
	t.Cleanup(func() {
		tunnelLookup = prev
		resetPinCache()
	})
	tunnelLookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("100.96.0.7")}, nil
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

func TestCheckHostEditTargetsScopesPeersToOwnedRoute(t *testing.T) {
	db := lifecycleDB(t)
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`INSERT INTO node_groups (id, name) VALUES (2, 'g2')`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id)
		   VALUES (2, 'edge2', 'http://127.0.0.1:2', 2)`,
		`INSERT INTO route_node_assignments (route_id, node_id) VALUES (11, 2)`,
		`INSERT INTO customer_wg_peer (id, client_id, node_id, name, assigned_ip, status)
		   VALUES (1, 1, 1, 'primary', '100.96.0.4', 'active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{DB: db}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	targets := HostEditTargets{OtherPeerIDs: []int64{1}}
	if err := svc.CheckHostEditTargets(ctx, 10, 1, targets); err != nil {
		t.Fatalf("sibling placement affected primary-only route: %v", err)
	}
	if err := svc.CheckHostEditTargets(ctx, 11, 1, targets); !errors.Is(err, ErrTunnelNotOnNode) {
		t.Fatalf("missing peer outside the service group: got %v, want ErrTunnelNotOnNode", err)
	}
	if err := svc.CheckHostEditTargets(ctx, 10, 2, targets); !errors.Is(err, ErrServiceNotYours) {
		t.Fatalf("wrong route owner: got %v, want ErrServiceNotYours", err)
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

func TestTunnelBindingDoesNotSelectDNSResolver(t *testing.T) {
	db := lifecycleDB(t)
	for _, q := range []string{
		`UPDATE caddy_nodes SET tunnel_enabled = 1 WHERE id = 1`,
		`INSERT INTO customer_wg_peer (id, client_id, node_id, name, assigned_ip, status)
		   VALUES (1, 1, 1, 'backend', '100.96.0.4', 'active')`,
		`UPDATE routes SET via_wg_peer_id = 1, backend_ip_override = 'app.internal',
		   backend_resolve_node_side = 1 WHERE id = 10`,
		`INSERT INTO route_upstreams (route_id, host, port, enabled) VALUES (10, '10.0.0.8', 80, 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	tunnelLookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.7")}, nil
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	build := func() caddyapi.Route {
		t.Helper()
		built, ids, err := svc.buildRoutesForNode(t.Context(), 1)
		if err != nil {
			t.Fatal(err)
		}
		return pickWP1(t, built, ids, 10)
	}
	answers, err := ResolveRoutePlacement(t.Context(), db, 10, false)
	if err != nil || len(answers) != 0 {
		t.Fatalf("placement resolved the unused primary: %v, err=%v", answers, err)
	}
	if r := build(); r.TargetRejected || r.DNSResolverViaWGPeerIP != "" || len(r.Upstreams) != 1 || r.Upstreams[0].Host != "10.0.0.8" {
		t.Fatal("tunnel binding displaced the active pool")
	}
	if _, err := db.Exec("UPDATE route_upstreams SET enabled = 0 WHERE route_id = 10"); err != nil {
		t.Fatal(err)
	}
	if r := build(); r.TargetRejected || r.UpstreamIP != "app.internal" || r.DNSResolverViaWGPeerIP != "" {
		t.Fatal("expected the node's default resolver")
	}
	if _, err := db.Exec("UPDATE routes SET dns_resolver_via_wg_peer_id = 1 WHERE id = 10"); err != nil {
		t.Fatal(err)
	}
	if r := build(); r.TargetRejected || r.UpstreamIP != "app.internal" || r.DNSResolverViaWGPeerIP != "100.96.0.4" {
		t.Fatal("explicit peer resolver lost")
	}
}

func TestBuildTunnelOwnerChecksDynamicResolverBeforePool(t *testing.T) {
	db := lifecycleDB(t)
	for _, q := range []string{
		`UPDATE caddy_nodes SET tunnel_enabled = 1 WHERE id = 1`,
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
	build := func() caddyapi.Route {
		t.Helper()
		built, ids, err := svc.buildRoutesForNode(t.Context(), 1)
		if err != nil {
			t.Fatal(err)
		}
		return pickWP1(t, built, ids, 10)
	}
	if !build().TargetRejected {
		t.Fatal("foreign resolver accepted")
	}
	if _, err := db.Exec("UPDATE routes SET dns_resolver_ip = '10.0.0.53' WHERE id = 10"); err != nil {
		t.Fatal(err)
	}
	if r := build(); r.TargetRejected || r.UpstreamIP != "dynamic.example" || r.DNSResolverIP != "10.0.0.53" || r.PinnedSNI != "" {
		t.Fatalf("node-side DNS replaced: host=%q resolver=%q rejected=%v", r.UpstreamIP, r.DNSResolverIP, r.TargetRejected)
	}
	answer = netip.MustParseAddr("100.96.0.3")
	if !build().TargetRejected {
		t.Fatal("foreign dynamic backend accepted")
	}
	if _, err := db.Exec("UPDATE routes SET dns_resolver_ip = NULL WHERE id = 10"); err != nil {
		t.Fatal(err)
	}
	if r := build(); r.TargetRejected || len(r.Upstreams) != 1 {
		t.Fatal("unused primary displaced a safe pool")
	}
	if _, err := db.Exec("UPDATE route_upstreams SET enabled = 0 WHERE route_id = 10"); err != nil {
		t.Fatal(err)
	}
	answer = netip.MustParseAddr("10.0.0.8")
	if r := build(); r.TargetRejected || r.UpstreamIP != "dynamic.example" {
		t.Fatal("panel answer replaced the node's default DNS")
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

func TestPlacementRequiresUsableLocalTunnelMember(t *testing.T) {
	db := lifecycleDB(t)
	ctx := t.Context()
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE caddy_nodes SET approved_at=NULL, current_routes=3 WHERE id=1`)
	exec(`INSERT INTO caddy_nodes (id,name,api_url,node_group_id,is_enabled,approved_at,health_status,max_routes,tunnel_enabled)
	      VALUES (2,'standby','http://127.0.0.1:2',1,1,CURRENT_TIMESTAMP,'healthy',10,0)`)
	exec(`INSERT INTO customer_wg_peer (id,node_id,client_id,peer_group_id,name,assigned_ip,status)
	      VALUES (1,1,1,'ha','base','100.96.0.3','active'), (2,2,1,'ha','local','100.96.0.4','active')`)
	exec(`UPDATE routes SET via_wg_peer_id=1, backend_ip_override='100.96.0.3' WHERE id=10`)
	exec(`UPDATE routes SET status='active', sso_provider_url='https://idp.internal', sso_via_wg_peer_id=1 WHERE id=11`)
	exec(`UPDATE routes SET backend_ip_override='app.internal', backend_resolve_node_side=1,
	      dns_resolver_via_wg_peer_id=1 WHERE id=12`)
	answers := PlacementDNS{"app.internal": nil}
	check := func(want error) {
		t.Helper()
		for _, id := range []int64{10, 11, 12} {
			if err := CheckRoutePlacement(ctx, db, id, 2, id == 10, answers); !errors.Is(err, want) {
				t.Fatalf("route %d placement = %v, want %v", id, err, want)
			}
		}
	}
	check(ErrTunnelNotOnNode)
	svc := &Service{DB: db}
	plan := ResolveFailoverPlacements(ctx, db, []int64{11})[11]
	if _, err := svc.failoverRoute(ctx, 11, 1, 1, plan); !errors.Is(err, errNoFailoverPeer) {
		t.Fatalf("SSO failover with disabled destination tunnel = %v", err)
	}

	exec(`UPDATE caddy_nodes SET tunnel_enabled=1 WHERE id=2`)
	exec(`UPDATE customer_wg_peer SET status='revoked' WHERE id=1`)
	check(nil)
	if dest, err := svc.failoverRoute(ctx, 11, 1, 1, plan); err != nil || dest != 2 {
		t.Fatalf("SSO failover with active sibling: destination=%d err=%v", dest, err)
	}
	// A new selection or clone must still reject the revoked base.
	if err := svc.CheckHostEditTargets(ctx, 11, 1, HostEditTargets{OtherPeerIDs: []int64{1}}); !errors.Is(err, ErrTunnelNotOnNode) {
		t.Fatalf("new SSO binding = %v", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := svc.PlaceClone(ctx, tx, 11, plan.Answers); !errors.Is(err, ErrTunnelNotOnNode) {
		t.Fatalf("cloned SSO binding = %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE customer_wg_peer SET status='revoked' WHERE id=2`)
	check(ErrTunnelNotOnNode)
}

func TestPlacementRequiresUsablePeerForDirectAddress(t *testing.T) {
	db := lifecycleDB(t)
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO caddy_nodes (id,name,api_url,node_group_id,is_enabled,approved_at,health_status,max_routes,tunnel_enabled)
	      VALUES (2,'standby','http://127.0.0.1:2',1,1,CURRENT_TIMESTAMP,'healthy',10,0)`)
	exec(`INSERT INTO customer_wg_peer (node_id,client_id,name,assigned_ip,status,pubkey)
	      VALUES (2,1,'local','100.96.0.4','active','AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=')`)
	exec(`UPDATE services SET backend_ip='100.96.0.4' WHERE id=1`)
	exec(`UPDATE routes SET backend_ip_override='app.internal' WHERE id=11`)
	answers := PlacementDNS{"app.internal": {netip.MustParseAddr("10.0.0.9"), netip.MustParseAddr("::ffff:100.96.0.4")}}
	check := func(want error) {
		t.Helper()
		for _, id := range []int64{10, 11} {
			if err := CheckRoutePlacement(t.Context(), db, id, 2, false, answers); !errors.Is(err, want) {
				t.Fatalf("route %d placement = %v, want %v", id, err, want)
			}
		}
	}
	check(ErrTunnelNotOnNode)
	svc := &Service{DB: db}
	plan := ResolveFailoverPlacements(t.Context(), db, []int64{10})[10]
	if _, err := svc.failoverRoute(t.Context(), 10, 1, 1, plan); !errors.Is(err, errNoFailoverPeer) {
		t.Fatalf("direct failover with disabled tunnel = %v", err)
	}
	exec(`UPDATE caddy_nodes SET tunnel_enabled=1 WHERE id=2`)
	check(nil)
	if dest, err := svc.failoverRoute(t.Context(), 10, 1, 1, plan); err != nil || dest != 2 {
		t.Fatalf("direct failover with enabled tunnel: destination=%d err=%v", dest, err)
	}
	exec(`UPDATE customer_wg_peer SET status='pending'`)
	check(nil)
	exec(`UPDATE customer_wg_peer SET status='revoked'`)
	check(ErrTunnelNotOnNode)
	exec(`UPDATE customer_wg_peer SET status='active', pubkey=NULL`)
	check(ErrTunnelNotOnNode)
	exec(`UPDATE customer_wg_peer SET pubkey='malformed'`)
	check(ErrTunnelNotOnNode)
}

func TestFailoverSkipsPoolShadowedByDynamicResolver(t *testing.T) {
	db := lifecycleDB(t)
	ctx := t.Context()
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO caddy_nodes (id,name,api_url,node_group_id,is_enabled,approved_at,health_status,max_routes,tunnel_enabled,tunnel_subnet)
	      VALUES (2,'standby','http://127.0.0.1:2',1,1,CURRENT_TIMESTAMP,'healthy',10,1,'100.96.0.0/16')`)
	exec(`INSERT INTO customer_wg_peer (id,node_id,client_id,name,assigned_ip,status,pubkey)
	      VALUES (1,2,1,'resolver','100.96.0.4','active','AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=')`)
	exec(`UPDATE routes SET backend_ip_override='app.internal', backend_resolve_node_side=1,
	      dns_resolver_ip='10.0.0.53' WHERE id=10`)
	exec(`INSERT INTO route_upstreams (route_id,host,port,enabled) VALUES
	      (10,'100.96.0.3',80,1),(10,'unused.internal',80,1)`)
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	tunnelLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "app.internal" {
			t.Errorf("unexpected lookup of %q", host)
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
	}
	plan := ResolveFailoverPlacements(ctx, db, []int64{10})[10]
	if plan.Err != nil || len(plan.Answers) != 1 || len(plan.Answers["app.internal"]) != 1 {
		t.Fatalf("dynamic placement = %+v", plan)
	}
	check := func(want error) {
		t.Helper()
		if err := CheckRoutePlacement(ctx, db, 10, 2, false, plan.Answers); !errors.Is(err, want) {
			t.Fatalf("placement = %v, want %v", err, want)
		}
	}
	check(nil)
	plan.Answers["app.internal"] = []netip.Addr{netip.MustParseAddr("100.96.0.3")}
	check(ErrForeignTunnel)
	plan.Answers["app.internal"] = []netip.Addr{netip.MustParseAddr("10.0.0.9")}
	exec(`INSERT INTO route_location_rules (route_id,path_glob,action,upstream_host,upstream_port)
	      VALUES (10,'/live','proxy','100.96.0.3',80)`)
	check(ErrForeignTunnel)
	exec(`UPDATE route_location_rules SET action='block' WHERE route_id=10`)
	exec(`UPDATE routes SET dns_resolver_ip='100.96.0.3' WHERE id=10`)
	check(ErrForeignTunnel)
	exec(`UPDATE routes SET dns_resolver_ip=NULL, dns_resolver_via_wg_peer_id=1 WHERE id=10`)
	if dest, err := (&Service{DB: db}).failoverRoute(ctx, 10, 1, 1, plan); err != nil || dest != 2 {
		t.Fatalf("peer resolver failover: destination=%d err=%v", dest, err)
	}

	// With no explicit resolver or a literal primary, the pool is live.
	exec(`UPDATE route_upstreams SET enabled=0 WHERE host='unused.internal'`)
	exec(`UPDATE routes SET dns_resolver_via_wg_peer_id=NULL WHERE id=10`)
	check(ErrForeignTunnel)
	exec(`UPDATE routes SET backend_ip_override='10.0.0.9', dns_resolver_ip='10.0.0.53' WHERE id=10`)
	check(ErrForeignTunnel)
	exec(`UPDATE routes SET backend_ip_override='app.internal', backend_resolve_node_side=0 WHERE id=10`)
	check(ErrForeignTunnel)
}

func TestReadPlacementMixedHostCollationsMySQL(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()
	ctx := t.Context()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Reproduce a database default different from the pool's fixed collation.
	for _, q := range []string{
		// Copy the migrated schema through a distinct name because LIKE
		// rejects using routes as both the source and the destination.
		`CREATE TEMPORARY TABLE placement_routes LIKE routes`,
		`CREATE TEMPORARY TABLE routes LIKE placement_routes`,
		`CREATE TEMPORARY TABLE route_upstreams (route_id INT, enabled INT, host VARCHAR(255) NOT NULL)
		 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TEMPORARY TABLE route_location_rules (route_id INT, action VARCHAR(16), upstream_host VARCHAR(255))
		 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci`,
		`INSERT INTO routes (id,service_id,caddy_node_id,domain,upstream_port,backend_ip_override)
		 VALUES (10,1,1,'route.example',80,'primary.example')`,
		`INSERT INTO route_upstreams VALUES (10,1,'pool.example')`,
		`INSERT INTO route_location_rules VALUES (10,'proxy','location.example')`,
	} {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	p, err := readPlacement(ctx, conn, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(p.children)
	if p.primary != "" || !slices.Equal(p.children, []string{"location.example", "pool.example"}) {
		t.Fatalf("primary=%q children=%v", p.primary, p.children)
	}
}

func TestPlacementChecksOnlyLiveDialsBeforeTransaction(t *testing.T) {
	db := lifecycleDB(t)
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`UPDATE services SET backend_ip='100.96.0.3'`,
		`UPDATE caddy_nodes SET tunnel_subnet='100.96.0.0/16', tunnel_enabled=1`,
		`INSERT INTO route_upstreams (route_id,host,port,enabled) VALUES
		 (10,'only.on.node',10001,1),(10,'100.96.0.3',10002,0)`,
		`INSERT INTO route_location_rules (route_id,path_glob,action,upstream_host,sort_order)
		 VALUES (10,'/blocked','block','100.96.0.3',0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	old := tunnelLookup
	t.Cleanup(func() { tunnelLookup = old })
	tunnelLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if db.Stats().InUse != 0 || host != "only.on.node" {
			t.Fatalf("unexpected lookup of %q with %d connections busy", host, db.Stats().InUse)
		}
		return nil, errors.New("no DNS")
	}
	ctx := context.Background()
	answers, err := ResolveRoutePlacement(ctx, db, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := CheckRoutePlacement(ctx, tx, 10, 1, true, answers); err != nil {
		t.Fatalf("unresolved member or shadowed primary blocked placement: %v", err)
	}
	answers["only.on.node"] = []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("::ffff:100.96.0.3")}
	if err := CheckRoutePlacement(ctx, tx, 10, 1, true, answers); !errors.Is(err, ErrForeignTunnel) {
		t.Fatalf("foreign second answer accepted: %v", err)
	}
	if _, err := tx.Exec("UPDATE route_upstreams SET enabled=0"); err != nil {
		t.Fatal(err)
	}
	if err := CheckRoutePlacement(ctx, tx, 10, 1, true, answers); !errors.Is(err, ErrForeignTunnel) {
		t.Fatalf("live primary accepted: %v", err)
	}
}

func TestTunnelOriginPinsSurviveDNSOutage(t *testing.T) {
	db := lifecycleDB(t)
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("UPDATE caddy_nodes SET tunnel_enabled=1, tunnel_subnet='100.96.0.0/16'"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET upstream_external=1, backend_ip_override='origin.example', upstream_scheme='https' WHERE id=10"); err != nil {
		t.Fatal(err)
	}
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	build := func(addrs ...netip.Addr) caddyapi.Route {
		t.Helper()
		tunnelLookup = func(context.Context, string) ([]netip.Addr, error) {
			if len(addrs) == 0 {
				return nil, streamguard.ErrUnresolved
			}
			return addrs, nil
		}
		svc := &Service{DB: db, Logger: slog.Default(), ExternalUpstreamAllowlist: []string{"origin.example"}}
		built, ids, err := svc.buildRoutesForNode(t.Context(), 1)
		if err != nil {
			t.Fatal(err)
		}
		return pickWP1(t, built, ids, 10)
	}
	if r := build(); r.TargetRejected || r.UpstreamIP != "origin.example" {
		t.Fatal("no prior answer for an exact origin")
	}
	safe := netip.MustParseAddr("192.0.2.15")
	for _, r := range []caddyapi.Route{build(safe), build()} {
		if r.TargetRejected || r.UpstreamIP != safe.String() || r.PinnedSNI != "origin.example" {
			t.Fatalf("origin dial=%q sni=%q rejected=%t", r.UpstreamIP, r.PinnedSNI, r.TargetRejected)
		}
	}
	if !build(safe, netip.MustParseAddr("::ffff:100.96.0.7")).TargetRejected || !build().TargetRejected {
		t.Fatal("reserved secondary answer must remain refused")
	}
}
