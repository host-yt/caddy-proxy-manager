package routes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

type testPinFunc func(string, int) (string, error)

func screenHTTPSet(infra *streamguard.InfraTargets, built []caddyapi.Route, ids []int64, pin testPinFunc) ([]caddyapi.Route, []int64, []httpDrop) {
	return screenPinnedHTTPSet(infra, built, ids, func(host string, port int) (pinEntry, error) {
		addr, err := pin(host, port)
		return pinEntry{addr: addr}, err
	})
}

func screenPinnedHTTPSet(infra *streamguard.InfraTargets, built []caddyapi.Route, ids []int64, pin pinFunc) ([]caddyapi.Route, []int64, []httpDrop) {
	ctx := context.Background()
	out, outIDs, drops, err := screenHTTPRoutes(ctx, ctx, infra, built, ids, make([]int64, len(built)), pin, newBuildLookup(), nil)
	if err != nil {
		panic(err) // These fixtures have no blocking lookups or cancellation.
	}
	return out, outIDs, drops
}

// Exercise ownership screening independently of the node's retry schedule.
func screenOwnedHTTPSet(ctx context.Context, infra *streamguard.InfraTargets, built []caddyapi.Route, ids []int64,
	resolve func(context.Context, *streamguard.InfraTargets, hostLookup, *pinLookup, time.Duration) (pinEntry, error),
	owners *tunnelOwners, clients map[int64]int64,
) ([]caddyapi.Route, []int64, []httpDrop, error) {
	dnsCtx, cancel := context.WithTimeout(ctx, buildDNSBudget)
	defer cancel()
	lookup := newBuildLookup()
	pin := func(host string, port int) (pinEntry, error) {
		job := &pinLookup{pinTarget: pinTarget{host: host, port: port}}
		return resolve(dnsCtx, infra, lookup, job, 0)
	}
	clientIDs := make([]int64, len(built))
	for i, id := range ids {
		clientIDs[i] = clients[id]
	}
	return screenHTTPRoutes(ctx, dnsCtx, infra, built, ids, clientIDs, pin, lookup, owners)
}

// noPin stands in for a resolver that is never consulted (IP-literal fixtures).
func noPin(host string, _ int) (string, error) { return host, nil }

// served returns the routes screening left serving traffic. A route whose
// target was refused stays in the set, and must render as nothing but the
// terminal 503 so a broader route on the host cannot serve its path.
func served(t *testing.T, out []caddyapi.Route, ids []int64) ([]caddyapi.Route, []int64) {
	t.Helper()
	var keptRoutes []caddyapi.Route
	var keptIDs []int64
	for i, r := range out {
		if !r.TargetRejected {
			keptRoutes, keptIDs = append(keptRoutes, r), append(keptIDs, ids[i])
			continue
		}
		raw, _ := json.Marshal(caddyapi.BuildRoute(r))
		js := string(raw)
		if !strings.Contains(js, `"X-Hpg-Quarantine":["target"]`) || !strings.Contains(js, `"terminal":true`) || strings.Contains(js, "reverse_proxy") {
			t.Errorf("rejected route %s must render as a terminal 503: %s", r.ID, js)
		}
	}
	return keptRoutes, keptIDs
}

// HPG-SEC-001: rows stored before HTTP target screening existed must not be
// re-emitted by boot push, resync or drift recovery - and a poisoned extra
// upstream or path rule must not take the whole route with it.
func TestScreenHTTPSetDropsInfraTargets(t *testing.T) {
	infra := screenTestInfra(t)
	built := []caddyapi.Route{
		{ID: "1", UpstreamIP: "10.0.0.5", UpstreamPort: 8080}, // customer origin, kept
		{ID: "2", UpstreamIP: "203.0.113.7", UpstreamPort: 8080},
		{ID: "3", UpstreamIP: "10.0.0.5", UpstreamPort: 2019},
		{ID: "4", UpstreamIP: "10.0.0.5", UpstreamPort: 8080,
			Upstreams: []caddyapi.Upstream{
				{Host: "10.0.0.6", Port: 8080},
				{Host: "127.0.0.1", Port: 2019},
			},
			LocationRules: []caddyapi.LocationRule{
				{Path: "/a", Action: "proxy", UpstreamHost: "10.0.0.7", UpstreamPort: 80},
				{Path: "/b", Action: "proxy", UpstreamHost: "10.66.0.4", UpstreamPort: 80},
				{Path: "/c", UpstreamHost: "10.66.0.4", UpstreamPort: 80}, // "" renders as proxy
			}},
		{ID: "5", Kind: "redirect", UpstreamIP: "0.0.0.0"}, // never dialed
	}
	out, ids, drops := screenHTTPSet(infra, built, []int64{1, 2, 3, 4, 5}, noPin)
	if len(out) != 5 {
		t.Fatalf("a refused route must stay as its 503, got %d routes", len(out))
	}
	out, ids = served(t, out, ids)
	if len(out) != 3 || len(ids) != 3 {
		t.Fatalf("want 3 emitted routes, got %d (%v)", len(out), ids)
	}
	if ids[0] != 1 || ids[1] != 4 || ids[2] != 5 {
		t.Fatalf("ids must stay paired with routes, got %v", ids)
	}
	if len(drops) != 5 { // routes 2 and 3, plus one upstream and two rules of route 4
		t.Fatalf("want 5 drops, got %d", len(drops))
	}
	survivor := out[1]
	if len(survivor.Upstreams) != 1 || survivor.Upstreams[0].Host != "10.0.0.6" {
		t.Errorf("only the admin-API upstream may be dropped, got %+v", survivor.Upstreams)
	}
	// A refused rule must keep its path as a block, or the path would fall
	// through to the primary backend.
	want := []caddyapi.LocationRule{
		{Path: "/a", Action: "proxy", UpstreamHost: "10.0.0.7", UpstreamPort: 80},
		{Path: "/b", Action: "block"},
		{Path: "/c", Action: "block"},
	}
	if fmt.Sprint(survivor.LocationRules) != fmt.Sprint(want) {
		t.Errorf("control-plane path rules must become blocks, got %+v", survivor.LocationRules)
	}
}

// fakePin resolves the test names and refuses the rebound ones, the way the
// real screener refuses an address that belongs to the control plane.
func fakePin(host string, _ int) (string, error) {
	switch host {
	case "app.tenant.example":
		return "198.51.100.10", nil
	case "api.tenant.example":
		return "198.51.100.11", nil
	case "pool-a.tenant.example":
		return "198.51.100.20", nil
	case "pool-b.tenant.example":
		return "198.51.100.21", nil
	case "sso.tenant.example":
		return "198.51.100.30", nil
	case "rebound.tenant.example":
		return "", errors.New("host rebound.tenant.example resolves to a blocked address")
	case "gone.tenant.example":
		return "", fmt.Errorf("%w: gone.tenant.example", streamguard.ErrUnresolved)
	}
	return host, nil
}

// A hostname handed to the node is re-resolved by the node on every dial, so
// the address that was screened is not necessarily the address that gets
// dialed. Every HTTP upstream kind is emitted as the address the panel
// screened, with the hostname kept for SNI.
func TestScreenHTTPSetPinsEveryUpstreamKind(t *testing.T) {
	infra := screenTestInfra(t)
	built := []caddyapi.Route{
		{ID: "1", UpstreamIP: "app.tenant.example", UpstreamPort: 443, UpstreamScheme: "https",
			LocationRules: []caddyapi.LocationRule{
				{Path: "/api", Action: "proxy", UpstreamHost: "api.tenant.example", UpstreamPort: 8443, UpstreamScheme: "https"},
			}},
		{ID: "2", UpstreamIP: "app.tenant.example", UpstreamPort: 443, UpstreamScheme: "https",
			Upstreams: []caddyapi.Upstream{
				{Host: "pool-a.tenant.example", Port: 8443},
				{Host: "10.0.0.9", Port: 8443},
			}},
	}
	out, _, drops := screenHTTPSet(infra, built, []int64{1, 2}, fakePin)
	if len(drops) != 0 || len(out) != 2 {
		t.Fatalf("nothing should drop: %d out, %d drops", len(out), len(drops))
	}

	primary := out[0]
	if primary.UpstreamIP != "198.51.100.10" || primary.PinnedSNI != "app.tenant.example" {
		t.Errorf("primary backend not pinned: dial=%q sni=%q", primary.UpstreamIP, primary.PinnedSNI)
	}
	lr := primary.LocationRules[0]
	if lr.UpstreamHost != "198.51.100.11" || lr.PinnedSNI != "api.tenant.example" {
		t.Errorf("location-rule upstream not pinned: dial=%q sni=%q", lr.UpstreamHost, lr.PinnedSNI)
	}
	pool := out[1]
	if pool.Upstreams[0].Host != "198.51.100.20" || pool.Upstreams[1].Host != "10.0.0.9" {
		t.Errorf("pool upstream not pinned: %+v", pool.Upstreams)
	}
	if pool.PinnedSNI != "pool-a.tenant.example" {
		t.Errorf("pool SNI must follow the pool, got %q", pool.PinnedSNI)
	}
	// The dial address must survive BuildRoute, with the origin hostname kept
	// as SNI so the https handshake still verifies against its own name.
	raw, err := json.Marshal(caddyapi.BuildRoute(primary))
	if err != nil {
		t.Fatalf("marshal route: %v", err)
	}
	js := string(raw)
	for _, want := range []string{
		`"dial":"198.51.100.10:443"`,
		`"server_name":"app.tenant.example"`,
		`"dial":"198.51.100.11:8443"`,
		`"server_name":"api.tenant.example"`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("emitted config missing %s: %s", want, js)
		}
	}
}

// A name that no longer screens clean takes only its own target with it.
func TestScreenHTTPSetDropsRebindOnEveryUpstreamKind(t *testing.T) {
	infra := screenTestInfra(t)
	built := []caddyapi.Route{
		{ID: "1", UpstreamIP: "rebound.tenant.example", UpstreamPort: 443},
		{ID: "2", UpstreamIP: "app.tenant.example", UpstreamPort: 443,
			Upstreams: []caddyapi.Upstream{
				{Host: "rebound.tenant.example", Port: 8443},
				{Host: "pool-b.tenant.example", Port: 8443},
			},
			LocationRules: []caddyapi.LocationRule{
				{Path: "/api", Action: "proxy", UpstreamHost: "rebound.tenant.example", UpstreamPort: 8443},
				{Path: "/ok", Action: "proxy", UpstreamHost: "api.tenant.example", UpstreamPort: 8443},
			}},
		// Never resolved, never pinned: emitting the name would hand the
		// destination back to the node unchecked.
		{ID: "3", UpstreamIP: "gone.tenant.example", UpstreamPort: 443},
	}
	out, ids, drops := screenHTTPSet(infra, built, []int64{1, 2, 3}, fakePin)
	out, ids = served(t, out, ids)
	if len(out) != 1 || ids[0] != 2 {
		t.Fatalf("only the partially poisoned route survives, got ids %v", ids)
	}
	if len(drops) != 4 {
		t.Fatalf("want 4 drops (2 routes, 1 upstream, 1 rule), got %d", len(drops))
	}
	survivor := out[0]
	if len(survivor.Upstreams) != 1 || survivor.Upstreams[0].Host != "198.51.100.21" {
		t.Errorf("clean pool member must stay, pinned: %+v", survivor.Upstreams)
	}
	if len(survivor.LocationRules) != 2 || survivor.LocationRules[0].Action != "block" || survivor.LocationRules[1].UpstreamHost != "198.51.100.11" {
		t.Errorf("rebound rule must block, clean rule stay pinned: %+v", survivor.LocationRules)
	}
}

// Pinning is skipped exactly where an operator accepted node-side resolution,
// and the deny set still runs on every one of those.
func TestScreenHTTPSetKeepsNamesTheNodeResolves(t *testing.T) {
	infra := screenTestInfra(t)
	built := []caddyapi.Route{
		{ID: "1", UpstreamIP: "app.tenant.example", UpstreamPort: 443, ResolveNodeSide: true},
		{ID: "2", UpstreamIP: "app.tenant.example", UpstreamPort: 443, External: true},
		// https pool over two different origins: one transport carries one
		// server_name, so these keep their names.
		{ID: "5", UpstreamIP: "app.tenant.example", UpstreamPort: 443, UpstreamScheme: "https",
			Upstreams: []caddyapi.Upstream{
				{Host: "pool-a.tenant.example", Port: 8443},
				{Host: "pool-b.tenant.example", Port: 8443},
			}},
	}
	out, _, drops := screenHTTPSet(infra, built, []int64{1, 2, 5}, fakePin)
	if len(drops) != 0 || len(out) != 3 {
		t.Fatalf("nothing should drop: %d out, %d drops", len(out), len(drops))
	}
	for _, r := range out[:2] {
		if r.UpstreamIP != "app.tenant.example" || r.PinnedSNI != "" {
			t.Errorf("route %s must keep its name: dial=%q sni=%q", r.ID, r.UpstreamIP, r.PinnedSNI)
		}
	}
	if out[2].Upstreams[0].Host != "pool-a.tenant.example" || out[2].PinnedSNI != "" {
		t.Errorf("mixed-name https pool must keep its names: %+v", out[2])
	}
	// The deny set is not waived by any of it.
	named := screenTestInfra(t)
	named.Add("node1.example.com")
	blocked := []caddyapi.Route{{ID: "9", UpstreamIP: "node1.example.com", UpstreamPort: 443, ResolveNodeSide: true}}
	if _, _, d := screenHTTPSet(named, blocked, []int64{9}, fakePin); len(d) != 1 {
		t.Errorf("a control-plane hostname must drop even when the node resolves it, got %d drops", len(d))
	}
}

// Exercise the real deny set and pin cache with deterministic DNS answers.
func pinTestLookup(resolve func(context.Context, string) (string, error)) hostLookup {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		addr, err := resolve(ctx, host)
		if errors.Is(err, streamguard.ErrUnresolved) {
			return nil, err
		}
		if err != nil {
			// A refused answer must be distinct from a DNS outage.
			addr = "127.0.0.1"
		}
		return []netip.Addr{netip.MustParseAddr(addr)}, nil
	}
}

func TestHTTPPinColdCacheSkipsUnusedPrimaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetPinCache()
		t.Cleanup(resetPinCache)
		var unused, healthy atomic.Int32
		lookup := pinTestLookup(func(ctx context.Context, host string) (string, error) {
			if strings.HasPrefix(host, "unused") {
				unused.Add(1)
				<-ctx.Done()
				return "", streamguard.ErrUnresolved
			}
			if host == "app.tenant.example" {
				healthy.Add(1)
			}
			return fakePin(host, 0)
		})

		const pools = 2 * pinWorkers
		built := make([]caddyapi.Route, pools+1)
		owners := make([]int64, len(built))
		for i := range pools {
			owners[i] = 10
			built[i] = caddyapi.Route{
				ID: fmt.Sprint(i), UpstreamIP: fmt.Sprintf("unused%d.example", i), UpstreamPort: 443,
				Upstreams: []caddyapi.Upstream{{Host: "pool-a.tenant.example", Port: 8443}},
			}
		}
		owners[pools] = 10
		built[pools] = caddyapi.Route{ID: "healthy", UpstreamIP: "app.tenant.example", UpstreamPort: 443}
		infra := screenTestInfra(t)
		svc := &Service{}
		pin, _, _ := svc.pinner(t.Context(), 1, infra, built, owners, nil, lookup)
		out, _, drops := screenPinnedHTTPSet(infra, built, nil, pin)
		if unused.Load() != 0 || healthy.Load() != 1 || len(drops) != 0 {
			t.Fatalf("unused lookups=%d healthy lookups=%d drops=%d", unused.Load(), healthy.Load(), len(drops))
		}
		if out[0].Upstreams[0].Host != "198.51.100.20" || out[pools].TargetRejected || out[pools].UpstreamIP != "198.51.100.10" {
			t.Fatal("pool or later route did not get its screened address")
		}
	})
}

func TestHTTPPinFallbackAfterLastMemberRefused(t *testing.T) {
	resetPinCache()
	t.Cleanup(resetPinCache)
	var refused atomic.Bool
	var fallbacks atomic.Int32
	lookup := pinTestLookup(func(_ context.Context, host string) (string, error) {
		switch host {
		case "rebound.tenant.example":
			refused.Store(true)
		case "app.tenant.example":
			if !refused.Load() {
				t.Error("primary resolved before pool screening")
			}
			fallbacks.Add(1)
		}
		return fakePin(host, 0)
	})
	built := []caddyapi.Route{
		{ID: "1", UpstreamIP: "app.tenant.example", UpstreamPort: 443,
			Upstreams: []caddyapi.Upstream{{Host: "rebound.tenant.example", Port: 8443}}},
		{ID: "2", UpstreamIP: "app.tenant.example", UpstreamPort: 443,
			Upstreams: []caddyapi.Upstream{{Host: "rebound.tenant.example", Port: 8443}}},
	}
	infra := screenTestInfra(t)
	pin, _, _ := (&Service{}).pinner(t.Context(), 1, infra, built, []int64{10, 20}, nil, lookup)
	out, _, drops := screenPinnedHTTPSet(infra, built, nil, pin)
	if len(drops) != 2 || fallbacks.Load() != 1 {
		t.Fatalf("drops=%d shared fallback lookups=%d", len(drops), fallbacks.Load())
	}
	for _, r := range out {
		if r.TargetRejected || len(r.Upstreams) != 0 || r.UpstreamIP != "198.51.100.10" || r.PinnedSNI != "app.tenant.example" {
			t.Errorf("route %s did not pin the fallback", r.ID)
		}
	}
}

func TestNodeSideOwnershipResumesAfterPinBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		prev := tunnelLookup
		t.Cleanup(func() { tunnelLookup = prev })
		peer := netip.MustParseAddr("100.96.0.7")
		owners := &tunnelOwners{enabled: true, peers: map[netip.Addr]int64{peer: 1}}
		tunnelLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(pinLookupTimeout - time.Millisecond):
				if host == "slow-0.example" {
					return []netip.Addr{peer}, nil
				}
				return nil, streamguard.ErrUnresolved
			}
		}
		built := make([]caddyapi.Route, 2*pinWorkers)
		clients := make([]int64, len(built))
		for i := range built {
			built[i] = caddyapi.Route{ResolveNodeSide: true, UpstreamIP: fmt.Sprintf("slow-%d.example", i), UpstreamPort: 80}
			clients[i] = 1
		}
		svc := &Service{}
		infra := streamguard.New()
		ctx := t.Context()
		for round := range 2 {
			pin, lookup, unfinished := svc.pinner(ctx, 1, infra, built, clients, owners, newBuildLookup())
			out, _, drops, err := screenHTTPRoutes(ctx, ctx, infra, built, nil, clients, pin, lookup, owners)
			if err != nil || unfinished != (round == 0) {
				t.Fatalf("round %d: unfinished=%v err=%v", round, unfinished, err)
			}
			if round == 0 {
				if len(drops) != pinWorkers || out[0].TargetRejected || !out[len(out)-1].TargetRejected {
					t.Fatalf("first round drops=%v", drops)
				}
				owners.peers[peer] = 2
			} else if len(drops) != 1 || !errors.Is(drops[0].cause, ErrForeignTunnel) ||
				!out[0].TargetRejected || out[len(out)-1].TargetRejected || out[len(out)-1].UpstreamIP != built[len(out)-1].UpstreamIP {
				t.Fatalf("retry failed to finish or reused a stale ownership verdict: %v", drops)
			}
		}
	})
}

func TestOwnershipRefreshWithoutPublication(t *testing.T) {
	svc := &Service{}
	peer := netip.MustParseAddr("100.96.0.7")
	owners := &tunnelOwners{peers: map[netip.Addr]int64{peer: 1}}
	built := []caddyapi.Route{
		{ResolveNodeSide: true, UpstreamIP: "first.example", UpstreamPort: 80},
		{ResolveNodeSide: true, UpstreamIP: "last.example", UpstreamPort: 80},
	}
	clients := []int64{1, 1}
	infra := streamguard.New()
	ctx := t.Context()
	for round := range 3 {
		lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
			if round == 1 && host == "last.example" {
				return nil, errPinBudget
			}
			if round == 2 && host == "first.example" {
				t.Error("refreshed the first name twice before finishing the last")
			}
			if round < 2 && host == "last.example" {
				return []netip.Addr{peer}, nil
			}
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
		}
		pin, answers, unfinished := svc.pinner(ctx, 1, infra, built, clients, owners, lookup)
		out, _, drops, err := screenHTTPRoutes(ctx, ctx, infra, built, nil, clients, pin, answers, owners)
		if err != nil || unfinished || out[0].TargetRejected || out[1].TargetRejected != (round == 1) {
			t.Fatalf("round %d: unfinished=%v drops=%v err=%v", round, unfinished, drops, err)
		}
		if round == 1 && (len(drops) != 1 || !errors.Is(drops[0].cause, ErrForeignTunnel)) {
			t.Fatalf("cached address did not follow the new owner: %v", drops)
		}
		owners.peers[peer] = 2
	}
}

func TestHTTPPinBudgetCannotWaiveSharedOwnershipLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetPinCache()
		prev := tunnelLookup
		t.Cleanup(func() {
			tunnelLookup = prev
			resetPinCache()
		})
		tunnelLookup = func(ctx context.Context, _ string) ([]netip.Addr, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		infra := screenTestInfra(t)
		lookup := newBuildLookup()
		ctx := t.Context()
		phase, cancel := context.WithTimeoutCause(ctx, time.Second, errPinBudget)
		defer cancel()
		if _, err := pinOnce(phase, infra, lookup, "shared.example"); !errors.Is(err, streamguard.ErrUnresolved) {
			t.Fatalf("interrupted pin: %v", err)
		}
		r := caddyapi.Route{ResolveNodeSide: true, UpstreamIP: "shared.example", UpstreamPort: 80}
		owners := &tunnelOwners{peers: map[netip.Addr]int64{netip.MustParseAddr("100.96.0.7"): 10}}
		screen := screenerFor(ctx, infra, r, nil, lookup, owners, 20)
		if _, _, err := screen(r.UpstreamIP, r.UpstreamPort, modePin); !errors.Is(err, streamguard.ErrUnresolved) {
			t.Fatalf("node-side name reused an interrupted ownership check: %v", err)
		}
	})
}

func TestHTTPPinFallbackChecksEachClientDuringRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetPinCache()
		t.Cleanup(resetPinCache)
		infra := screenTestInfra(t)
		infra.Add("blocked.example")
		peer := netip.MustParseAddr("100.96.0.7")
		owners := &tunnelOwners{peers: map[netip.Addr]int64{peer: 10}}
		clients := []int64{10, 20, 20}
		pool := []caddyapi.Upstream{{Host: "shared.example", Port: 443}, {Host: "blocked.example", Port: 443}}
		built := []caddyapi.Route{
			{UpstreamIP: "unused.example", UpstreamPort: 443, UpstreamScheme: "https", Upstreams: pool},
			{UpstreamIP: "fallback.example", UpstreamPort: 443, UpstreamScheme: "https", Upstreams: pool},
			{UpstreamIP: "http-fallback.example", UpstreamPort: 443, UpstreamScheme: "http", Upstreams: pool},
		}
		var shared atomic.Int32
		lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "shared.example":
				if shared.Add(1) > 1 {
					return nil, streamguard.ErrUnresolved
				}
				return []netip.Addr{netip.MustParseAddr("10.0.0.5"), peer}, nil
			case "fallback.example":
				return []netip.Addr{netip.MustParseAddr("10.0.0.6")}, nil
			case "http-fallback.example":
				return []netip.Addr{netip.MustParseAddr("10.0.0.7")}, nil
			default:
				t.Errorf("unexpected lookup of %q", host)
				return nil, streamguard.ErrUnresolved
			}
		}
		svc := &Service{}
		for i, wantCalls := range []int32{1, 2, 2} {
			if i == 1 {
				time.Sleep(pinFresh)
			}
			ctx := t.Context()
			pin, _, unfinished := svc.pinner(ctx, 1, infra, built, clients, owners, lookup)
			out, _, drops, err := screenHTTPRoutes(ctx, ctx, infra, built, []int64{1, 2, 3}, clients, pin, lookup, owners)
			if err != nil || unfinished || shared.Load() != wantCalls || len(drops) != 5 ||
				!errors.Is(drops[1].cause, ErrForeignTunnel) || !errors.Is(drops[3].cause, ErrForeignTunnel) {
				t.Fatalf("round %d: calls=%d unfinished=%v drops=%+v err=%v", i, shared.Load(), unfinished, drops, err)
			}
			// Both protocols reject the mixed answer for the other client.
			if out[0].TargetRejected || len(out[0].Upstreams) != 1 || out[0].Upstreams[0].Host != "shared.example" ||
				out[1].TargetRejected || len(out[1].Upstreams) != 0 || out[1].UpstreamIP != "10.0.0.6" ||
				out[2].TargetRejected || len(out[2].Upstreams) != 0 || out[2].UpstreamIP != "10.0.0.7" {
				t.Fatalf("round %d: unexpected pool or fallback selection", i)
			}
		}
	})
}

func TestHTTPPinFallbackDoesNotWaitForOtherClients(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetPinCache()
		t.Cleanup(resetPinCache)
		start := time.Now()
		lookup := pinTestLookup(func(ctx context.Context, host string) (string, error) {
			switch host {
			case "sso.tenant.example":
				time.Sleep(time.Second)
			case "app.tenant.example":
				if elapsed := time.Since(start); elapsed != time.Second {
					t.Errorf("fallback started at %v, want immediately after SSO", elapsed)
				}
			case "api.tenant.example":
				if elapsed := time.Since(start); elapsed != 0 {
					t.Errorf("literal-only pool waited %v for unrelated DNS", elapsed)
				}
			default:
				if strings.HasPrefix(host, "slow") {
					<-ctx.Done()
					return "", streamguard.ErrUnresolved
				}
			}
			return fakePin(host, 0)
		})
		built := []caddyapi.Route{
			{UpstreamIP: "slow.example", UpstreamPort: 443, Upstreams: make([]caddyapi.Upstream, 3*pinWorkers)},
			{UpstreamIP: "app.tenant.example", UpstreamPort: 443, SSOProviderURL: "https://sso.tenant.example",
				Upstreams: []caddyapi.Upstream{{Host: "rebound.tenant.example", Port: 8443}}},
			{UpstreamIP: "api.tenant.example", UpstreamPort: 443,
				Upstreams: []caddyapi.Upstream{{Host: "127.0.0.1", Port: 2019}}},
		}
		for i := range built[0].Upstreams {
			built[0].Upstreams[i] = caddyapi.Upstream{Host: fmt.Sprintf("slow%d.example", i), Port: 443}
		}
		infra := screenTestInfra(t)
		pin, _, unfinished := (&Service{}).pinner(t.Context(), 1, infra, built, []int64{10, 20, 30}, nil, lookup)
		out, _, _ := screenPinnedHTTPSet(infra, built, nil, pin)
		if !unfinished || time.Since(start) != pinBudget || !out[0].TargetRejected {
			t.Fatal("only the slow pool should exhaust the shared budget")
		}
		if out[1].TargetRejected || out[1].UpstreamIP != "198.51.100.10" ||
			out[2].TargetRejected || out[2].UpstreamIP != "198.51.100.11" {
			t.Fatal("a ready fallback lost its turn to another client's slow pool")
		}
	})
}

func TestHTTPPinRefreshDuringUnfinishedRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetPinCache()
		t.Cleanup(resetPinCache)
		var fast atomic.Int32
		lookup := pinTestLookup(func(ctx context.Context, host string) (string, error) {
			if host == "app.tenant.example" {
				return fmt.Sprintf("198.51.100.%d", fast.Add(1)), nil
			}
			<-ctx.Done()
			return "", streamguard.ErrUnresolved
		})
		built := []caddyapi.Route{
			{UpstreamIP: "app.tenant.example", UpstreamPort: 443},
			{UpstreamIP: "slow.example", UpstreamPort: 443, Upstreams: make([]caddyapi.Upstream, 5*pinWorkers)},
		}
		for i := range built[1].Upstreams {
			built[1].Upstreams[i] = caddyapi.Upstream{Host: fmt.Sprintf("slow%d.example", i), Port: 443}
		}
		svc := &Service{}
		infra := screenTestInfra(t)
		check := func(want string) {
			t.Helper()
			pin, _, unfinished := svc.pinner(t.Context(), 1, infra, built, []int64{10, 20}, nil, lookup)
			out, _, _ := screenPinnedHTTPSet(infra, built, nil, pin)
			if !unfinished || out[0].TargetRejected || out[0].UpstreamIP != want {
				t.Fatalf("unfinished=%v dial=%s, want %s during unfinished round", unfinished, out[0].UpstreamIP, want)
			}
		}
		check("198.51.100.1")
		check("198.51.100.1")
		time.Sleep(pinFresh)
		check("198.51.100.2")
		time.Sleep(5 * time.Minute)
		check("198.51.100.3")
	})
}

func TestHTTPPinSlowRefreshesDoNotProlongRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetPinCache()
		t.Cleanup(resetPinCache)
		lookup := pinTestLookup(func(ctx context.Context, _ string) (string, error) {
			select {
			case <-ctx.Done():
				return "", streamguard.ErrUnresolved
			case <-time.After(pinLookupTimeout - time.Millisecond):
				return "198.51.100.10", nil
			}
		})
		built := make([]caddyapi.Route, 2*pinWorkers)
		owners := make([]int64, len(built))
		for i := range built {
			built[i] = caddyapi.Route{UpstreamIP: fmt.Sprintf("app%d.example", i), UpstreamPort: 443}
			owners[i] = int64(i + 1)
		}
		svc := &Service{}
		infra := screenTestInfra(t)
		// Even when pins expire between retries, the round must make
		// progress while giving previously successful clients turns.
		for i, want := range []int{pinWorkers, pinWorkers + pinWorkers/2, len(built)} {
			pin, _, unfinished := svc.pinner(t.Context(), 1, infra, built, owners, nil, lookup)
			servedCount := 0
			for _, r := range built {
				if _, err := pin(r.UpstreamIP, r.UpstreamPort); err == nil {
					servedCount++
				}
			}
			if servedCount != want || unfinished != (want < len(built)) {
				t.Fatalf("build %d: served=%d, want %d, unfinished=%v", i, servedCount, want, unfinished)
			}
			time.Sleep(5 * time.Minute)
		}
	})
}

func TestHTTPPinRetriesInterruptedFallback(t *testing.T) {
	for _, delay := range []time.Duration{0, 5 * time.Minute} {
		t.Run(delay.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				resetPinCache()
				t.Cleanup(resetPinCache)
				var members, fallbacks atomic.Int32
				lookup := pinTestLookup(func(ctx context.Context, host string) (string, error) {
					if host == "slow.example" {
						members.Add(1)
						<-ctx.Done()
						return "", streamguard.ErrUnresolved
					}
					fallbacks.Add(1)
					select {
					case <-ctx.Done():
						return "", streamguard.ErrUnresolved
					case <-time.After(2500 * time.Millisecond):
						return fakePin(host, 0)
					}
				})
				svc := &Service{}
				infra := screenTestInfra(t)
				built := []caddyapi.Route{{
					UpstreamIP: "app.tenant.example", UpstreamPort: 443,
					Upstreams: []caddyapi.Upstream{{Host: "slow.example", Port: 8443}},
				}}
				build := func() caddyapi.Route {
					pin, _, unfinished := svc.pinner(t.Context(), 1, infra, built, []int64{10}, nil, lookup)
					out, _, _ := screenPinnedHTTPSet(infra, built, nil, pin)
					if unfinished != out[0].TargetRejected {
						t.Fatalf("unfinished=%v rejected=%v", unfinished, out[0].TargetRejected)
					}
					return out[0]
				}
				start := time.Now()
				if r := build(); !r.TargetRejected || time.Since(start) != pinBudget || fallbacks.Load() != 1 {
					t.Fatal("cold build must stop during the fallback and block the route")
				}
				time.Sleep(delay)
				r := build()
				if r.TargetRejected || r.UpstreamIP != "198.51.100.10" || members.Load() != 1 || fallbacks.Load() != 2 {
					t.Fatalf("retry: rejected=%v dial=%s members=%d fallbacks=%d", r.TargetRejected, r.UpstreamIP, members.Load(), fallbacks.Load())
				}
			})
		})
	}
}

func TestHTTPPinResumesAfterBudgetExhaustion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetPinCache()
		t.Cleanup(resetPinCache)
		// A refused DNS answer must not revive an older pin on the next sweep.
		pinnedAddrs.Lock()
		pinnedAddrs.m["slow0.example|8443"] = pinEntry{
			addr: "198.51.100.20", addrs: []netip.Addr{netip.MustParseAddr("198.51.100.20")}, at: time.Now().Add(-time.Hour),
		}
		pinnedAddrs.Unlock()
		var slow, fallback atomic.Int32
		lookup := pinTestLookup(func(ctx context.Context, host string) (string, error) {
			if strings.HasPrefix(host, "slow") {
				slow.Add(1)
				if host == "slow0.example" {
					time.Sleep(pinLookupTimeout - time.Millisecond)
					return "", errors.New("blocked address")
				}
				<-ctx.Done()
				return "", streamguard.ErrUnresolved
			}
			if host == "app.tenant.example" {
				fallback.Add(1)
			}
			return fakePin(host, 0)
		})
		built := []caddyapi.Route{
			{ID: "1", UpstreamIP: "app.tenant.example", UpstreamPort: 443,
				Upstreams: make([]caddyapi.Upstream, 2*pinWorkers)},
			{ID: "2", UpstreamIP: "api.tenant.example", UpstreamPort: 443},
		}
		for i := range built[0].Upstreams {
			built[0].Upstreams[i] = caddyapi.Upstream{Host: fmt.Sprintf("slow%d.example", i), Port: 8443}
		}
		svc := &Service{}
		infra := screenTestInfra(t)
		build := func() []caddyapi.Route {
			t.Helper()
			start := time.Now()
			pin, _, _ := svc.pinner(t.Context(), 1, infra, built, []int64{10, 10}, nil, lookup)
			out, _, _ := screenPinnedHTTPSet(infra, built, nil, pin)
			if elapsed := time.Since(start); elapsed > pinBudget {
				t.Fatalf("pool and fallback exceeded shared budget: %v", elapsed)
			}
			return out
		}
		if out := build(); !out[0].TargetRejected || !out[1].TargetRejected || fallback.Load() != 0 {
			t.Fatal("unresolved targets must stay blocked when the budget runs out")
		}
		// Even a delayed retry can arrive after all the slow names
		// would ordinarily be eligible again.
		time.Sleep(5 * time.Minute)
		out := build()
		if out[0].TargetRejected || out[0].UpstreamIP != "198.51.100.10" || out[0].PinnedSNI != "app.tenant.example" ||
			out[1].TargetRejected || out[1].UpstreamIP != "198.51.100.11" || fallback.Load() != 1 {
			t.Fatal("skipped fallback and later primary did not get a turn on the next sweep")
		}
		// The second wave was interrupted at five seconds. Only those
		// members need another turn to finish the round.
		if slow.Load() != 3*pinWorkers {
			t.Fatalf("unexpected lookups after resuming the round: %d", slow.Load())
		}
		time.Sleep(5 * time.Minute)
		build()
		if slow.Load() != 5*pinWorkers {
			t.Fatalf("slow lookups did not resume after the round finished: %d", slow.Load())
		}
	})
}

func TestHTTPPinBudgetSharesWorkersAcrossClients(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetPinCache()
		t.Cleanup(resetPinCache)
		var active, slow, fast atomic.Int32
		lookup := pinTestLookup(func(ctx context.Context, host string) (string, error) {
			if active.Add(1) > pinWorkers {
				t.Error("too many concurrent lookups")
			}
			defer active.Add(-1)
			if host == "app.tenant.example" {
				fast.Add(1)
				return "198.51.100.10", nil
			}
			slow.Add(1)
			<-ctx.Done()
			return "", streamguard.ErrUnresolved
		})
		infra := screenTestInfra(t)
		built := []caddyapi.Route{
			{ID: "1", UpstreamIP: "slow.example", UpstreamPort: 443,
				Upstreams:     make([]caddyapi.Upstream, 40),
				LocationRules: []caddyapi.LocationRule{{Path: "/app", UpstreamHost: "app.tenant.example", UpstreamPort: 443}}},
			{ID: "2", UpstreamIP: "app.tenant.example", UpstreamPort: 443,
				SSOProviderURL: "https://app.tenant.example"},
		}
		for i := range built[0].Upstreams {
			built[0].Upstreams[i] = caddyapi.Upstream{
				Host: fmt.Sprintf("slow%d.example", i), Port: 443,
			}
		}
		svc := &Service{}
		start := time.Now()
		pin, _, _ := svc.pinner(t.Context(), 1, infra, built, []int64{10, 20}, nil, lookup)
		out, ids, drops := screenPinnedHTTPSet(infra, built, []int64{1, 2}, pin)
		if elapsed := time.Since(start); elapsed > pinBudget || slow.Load() == 0 || fast.Load() != 1 {
			t.Fatalf("elapsed=%v slow=%d fast=%d", elapsed, slow.Load(), fast.Load())
		}
		out, ids = served(t, out, ids)
		if len(drops) != 41 || len(out) != 1 || ids[0] != 2 || out[0].UpstreamIP != "198.51.100.10" || out[0].SSOResolver != "198.51.100.10" {
			t.Fatalf("drops=%d surviving routes=%v", len(drops), ids)
		}
	})
}

func pinOnce(ctx context.Context, infra *streamguard.InfraTargets, lookup hostLookup, host string) (pinEntry, error) {
	job := &pinLookup{pinTarget: pinTarget{host: host, port: 443}}
	return (&Service{}).pinHTTPTarget(ctx, infra, lookup, job, pinRetry)
}

func TestHTTPPinRetryAndBudgetFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resetPinCache()
		t.Cleanup(resetPinCache)
		infra := screenTestInfra(t)
		calls := 0
		lookup := pinTestLookup(func(context.Context, string) (string, error) {
			calls++
			if calls == 1 || calls == 4 {
				return "198.51.100.10", nil
			}
			return "", streamguard.ErrUnresolved
		})
		pin := func(ctx context.Context, host string, want string) {
			t.Helper()
			entry, err := pinOnce(ctx, infra, lookup, host)
			got := entry.addr
			if (want == "" && err == nil) || (want != "" && (err != nil || got != want)) {
				t.Fatalf("%s: got %q, %v, want %q", host, got, err, want)
			}
		}
		ctx := t.Context()
		pin(ctx, "known.example", "198.51.100.10")
		time.Sleep(pinFresh)
		expired, cancel := context.WithTimeout(ctx, 0)
		defer cancel()
		pin(expired, "known.example", "198.51.100.10")
		pin(expired, "new.example", "")
		pin(ctx, "known.example", "198.51.100.10")
		pin(ctx, "new.example", "")
		time.Sleep(pendingBackoffBase)
		pin(ctx, "known.example", "198.51.100.10")
		pin(ctx, "new.example", "")
		if calls != 3 {
			t.Fatalf("lookups before retry: %d", calls)
		}
		infra.Add("198.51.100.10")
		pin(ctx, "known.example", "")
		time.Sleep(pinRetry)
		infra = screenTestInfra(t)
		pin(ctx, "new.example", "198.51.100.10")
	})
}

// DNS that stops answering must not hand the destination back to the node:
// the last screened address keeps being emitted.
func TestPinHTTPTargetFreezesLastScreenedAddress(t *testing.T) {
	infra := screenTestInfra(t)
	resetPinCache()
	t.Cleanup(resetPinCache)

	calls := 0
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		calls++
		if calls == 1 {
			return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
		}
		return nil, fmt.Errorf("%w: %s", streamguard.ErrUnresolved, host)
	}

	got, err := pinOnce(t.Context(), infra, lookup, "app.tenant.example")
	if err != nil || got.addr != "198.51.100.10" {
		t.Fatalf("first pin: %q %v", got.addr, err)
	}
	// Age the entry past the freshness window so the failing lookup is reached.
	pinnedAddrs.Lock()
	got.at = time.Now().Add(-time.Hour)
	pinnedAddrs.m["app.tenant.example|443"] = got
	pinnedAddrs.Unlock()

	got, err = pinOnce(t.Context(), infra, lookup, "app.tenant.example")
	if err != nil || got.addr != "198.51.100.10" || calls != 2 {
		t.Fatalf("resolution failure must keep the screened address, got %q %v, calls=%d", got.addr, err, calls)
	}
	// A name with no screened address on record stays refused.
	if _, err := pinOnce(t.Context(), infra, lookup, "never-seen.tenant.example"); err == nil {
		t.Error("an unknown name that does not resolve must not be authorised")
	}
}

// With a pool present nothing dials the single backend field, so a stale name
// left in it must not be able to take the route down - while the members that
// are dialed stay fully screened.
func TestScreenHTTPSetIgnoresUnusedPrimaryWhenPoolPresent(t *testing.T) {
	infra := screenTestInfra(t)
	built := []caddyapi.Route{
		{ID: "1", UpstreamIP: "gone.tenant.example", UpstreamPort: 443,
			Upstreams: []caddyapi.Upstream{
				{Host: "pool-a.tenant.example", Port: 8443},
				{Host: "rebound.tenant.example", Port: 8443},
			}},
	}
	out, _, drops := screenHTTPSet(infra, built, []int64{1}, fakePin)
	if len(out) != 1 {
		t.Fatalf("route must survive an unused primary: %d drops", len(drops))
	}
	if len(out[0].Upstreams) != 1 || out[0].Upstreams[0].Host != "198.51.100.20" {
		t.Errorf("dialed pool members stay screened and pinned: %+v", out[0].Upstreams)
	}
	if len(drops) != 1 || drops[0].part != "upstream" {
		t.Errorf("want exactly the poisoned upstream dropped, got %+v", drops)
	}
}

// HPG-SEC-001a: a custom DNS resolver (or an auto-bound tunnel peer) is not a
// waiver. The panel still picks and screens the address, and the resolver that
// no longer decides anything is dropped from the emitted config.
func TestScreenHTTPSetPinsResolverBackedNames(t *testing.T) {
	infra := screenTestInfra(t)
	built := []caddyapi.Route{
		{ID: "1", UpstreamIP: "app.tenant.example", UpstreamPort: 443, BackendResolver: "10.0.0.53"},
		{ID: "2", UpstreamIP: "app.tenant.example", UpstreamPort: 443, DNSResolverIP: "10.0.0.53"},
		{ID: "3", UpstreamIP: "app.tenant.example", UpstreamPort: 443, DNSResolverViaWGPeerIP: "10.77.0.2"},
		// The tenant's own resolver answering with infra must not get through.
		{ID: "4", UpstreamIP: "rebound.tenant.example", UpstreamPort: 443, DNSResolverViaWGPeerIP: "10.77.0.2"},
	}
	out, ids, drops := screenHTTPSet(infra, built, []int64{1, 2, 3, 4}, fakePin)
	out, _ = served(t, out, ids)
	if len(out) != 3 || len(drops) != 1 || drops[0].part != "primary backend" {
		t.Fatalf("want 3 kept and the poisoned name dropped: %d out, %+v", len(out), drops)
	}
	for _, r := range out {
		if r.UpstreamIP != "198.51.100.10" || r.PinnedSNI != "app.tenant.example" {
			t.Errorf("route %s not pinned by the panel: dial=%q sni=%q", r.ID, r.UpstreamIP, r.PinnedSNI)
		}
		if r.BackendResolver != "" || r.DNSResolverIP != "" || r.DNSResolverViaWGPeerIP != "" {
			t.Errorf("route %s still carries a node-side resolver: %+v", r.ID, r)
		}
	}
}

// HPG-SEC-001a: a bound tunnel peer dials the peer address the panel screened;
// only the super_admin waiver hands a name to the node.
func TestTunnelBackendDialPinsNameToPeer(t *testing.T) {
	const peer = "10.77.0.2"
	cases := []struct {
		name                      string
		external, resolveNodeSide bool
		backend, peerIP, want     string
	}{
		{"name collapses to peer", false, false, "app.tenant.example", peer, peer},
		{"waiver keeps the name", false, true, "app.tenant.example", peer, "app.tenant.example"},
		{"external keeps its fqdn", true, false, "origin.example.com", peer, "origin.example.com"},
		{"literal untouched", false, false, "10.77.0.9", peer, "10.77.0.9"},
		{"no tunnel, no collapse", false, false, "app.tenant.example", "", "app.tenant.example"},
	}
	for _, c := range cases {
		if got := tunnelBackendDial(c.external, c.resolveNodeSide, c.backend, c.peerIP); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

// HPG-SEC-001b: the SSO provider is a tenant-controlled dial target - it feeds
// the UNAUTHENTICATED outpost passthrough - so it is screened and pinned like
// any other, and a route whose provider fails the screen is held back.
func TestScreenHTTPSetScreensSSOProvider(t *testing.T) {
	infra := screenTestInfra(t)
	built := []caddyapi.Route{
		{ID: "1", UpstreamIP: "10.0.0.5", UpstreamPort: 8080, SSOProviderURL: "https://sso.tenant.example"},
		{ID: "2", UpstreamIP: "10.0.0.5", UpstreamPort: 8080, SSOProviderURL: "http://203.0.113.7:9000"},
		{ID: "3", UpstreamIP: "10.0.0.5", UpstreamPort: 8080, SSOProviderURL: "http://10.0.0.5:2019"},
		{ID: "4", UpstreamIP: "10.0.0.5", UpstreamPort: 8080, SSOProviderURL: "http://10.66.0.9:9000"},
		// Tunnel-bound provider: the peer address is screened as a literal.
		{ID: "5", UpstreamIP: "10.0.0.5", UpstreamPort: 8080,
			SSOProviderURL: "https://sso.tenant.example", SSOResolver: "10.66.0.9"},
		// A redirect route emits the SSO subroutes too - no free pass.
		{ID: "6", Kind: "redirect", RedirectURL: "https://elsewhere.example",
			SSOProviderURL: "http://203.0.113.7:9000"},
	}
	out, ids, drops := screenHTTPSet(infra, built, []int64{1, 2, 3, 4, 5, 6}, fakePin)
	out, _ = served(t, out, ids)
	if len(out) != 1 || len(drops) != 5 {
		t.Fatalf("only the clean provider may be emitted: %d out, %d drops", len(out), len(drops))
	}
	for _, d := range drops {
		if d.part != "sso provider" {
			t.Errorf("wrong drop part %q", d.part)
		}
	}
	if out[0].SSOResolver != "198.51.100.30" {
		t.Fatalf("provider name not pinned: %q", out[0].SSOResolver)
	}
	// The pin must survive emission, with the provider name kept as SNI.
	raw, err := json.Marshal(caddyapi.BuildRoute(out[0]))
	if err != nil {
		t.Fatalf("marshal route: %v", err)
	}
	js := string(raw)
	for _, want := range []string{`"dial":"198.51.100.30:443"`, `"server_name":"sso.tenant.example"`} {
		if !strings.Contains(js, want) {
			t.Errorf("emitted SSO config missing %s: %s", want, js)
		}
	}
	if strings.Contains(js, "sso.tenant.example:443") {
		t.Errorf("unpinned provider name still dialed: %s", js)
	}
}

// When screening empties the pool the renderer falls back to the single
// backend field, so that primary is live again and must be pinned - or the
// route dropped - instead of handing the node an unscreened name.
func TestScreenHTTPSetPinsPrimaryWhenPoolEmpties(t *testing.T) {
	infra := screenTestInfra(t)
	built := []caddyapi.Route{
		{ID: "1", UpstreamIP: "app.tenant.example", UpstreamPort: 443,
			Upstreams: []caddyapi.Upstream{{Host: "rebound.tenant.example", Port: 8443}}},
		{ID: "2", UpstreamIP: "rebound.tenant.example", UpstreamPort: 443,
			Upstreams: []caddyapi.Upstream{{Host: "127.0.0.1", Port: 2019}}},
	}
	out, ids, drops := screenHTTPSet(infra, built, []int64{1, 2}, fakePin)
	out, ids = served(t, out, ids)
	if len(out) != 1 || ids[0] != 1 {
		t.Fatalf("route 2 has no safe destination left and must drop: out=%v drops=%d", ids, len(drops))
	}
	if out[0].UpstreamIP != "198.51.100.10" || out[0].PinnedSNI != "app.tenant.example" || len(out[0].Upstreams) != 0 {
		t.Errorf("fallback primary must be pinned: %+v", out[0])
	}
}

func TestHTTPPoolScreensReservedPrimaryOnlyOnFallback(t *testing.T) {
	t.Setenv("REDIS_ADDR", "10.0.0.9:6379")
	t.Setenv("APP_INTERNAL_HOST", "10.0.0.2")
	t.Setenv("CADDY_ADMIN_URL", "")
	svc := &Service{DB: lifecycleDB(t)}
	built := []caddyapi.Route{
		{ID: "1", UpstreamIP: "10.0.0.9", UpstreamPort: 6379,
			Upstreams: []caddyapi.Upstream{{Host: "10.0.0.9", Port: 8080}}},
		{ID: "2", UpstreamIP: "10.0.0.9", UpstreamPort: 6379,
			Upstreams: []caddyapi.Upstream{{Host: "127.0.0.1", Port: 2019}}},
	}
	out, ids, drops, _, err := svc.screenHTTPTargets(t.Context(), 1, built, []int64{1, 2}, []int64{1, 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, ids = served(t, out, ids)
	if len(out) != 1 || ids[0] != 1 || len(drops) != 2 ||
		drops[0].part != "upstream" || drops[1].part != "primary backend" {
		t.Fatalf("only the empty pool should fall back and be rejected, served=%v drops=%+v", ids, drops)
	}
	raw, err := json.Marshal(caddyapi.BuildRoute(out[0]))
	if err != nil || !strings.Contains(string(raw), `"dial":"10.0.0.9:8080"`) || strings.Contains(string(raw), "10.0.0.9:6379") {
		t.Fatalf("expected only the safe pool dial, got %s, err=%v", raw, err)
	}
}

// A stored resolver must not override a screened pool and dial the unused primary.
func TestScreenHTTPSetPoolDropsResolverOverride(t *testing.T) {
	infra := screenTestInfra(t)
	built := []caddyapi.Route{
		{ID: "1", UpstreamIP: "rebound.tenant.example", UpstreamPort: 80, DNSResolverIP: "192.0.2.53",
			Upstreams: []caddyapi.Upstream{{Host: "pool-a.tenant.example", Port: 80}}},
	}
	out, _, _ := screenHTTPSet(infra, built, []int64{1}, fakePin)
	if len(out) != 1 {
		t.Fatal("route with a clean pool must survive")
	}
	js, _ := json.Marshal(caddyapi.BuildRoute(out[0]))
	if strings.Contains(string(js), "dynamic_upstreams") || !strings.Contains(string(js), `"dial":"198.51.100.20:80"`) {
		t.Errorf("pool must be dialed, not the resolver-backed primary: %s", js)
	}
}

// An allow-listed external origin is resolved on the node, but that waiver
// belongs to the origin alone: location and SSO targets on the same route are
// still pinned, and a rebound one still drops.
func TestScreenHTTPSetExternalWaiverCoversOriginOnly(t *testing.T) {
	infra := screenTestInfra(t)
	built := []caddyapi.Route{
		{ID: "1", UpstreamIP: "app.tenant.example", UpstreamPort: 443, UpstreamScheme: "https", External: true,
			SSOProviderURL: "https://sso.tenant.example",
			LocationRules: []caddyapi.LocationRule{
				{Path: "/api", Action: "proxy", UpstreamHost: "api.tenant.example", UpstreamPort: 8443, UpstreamScheme: "https"},
				{Path: "/bad", Action: "proxy", UpstreamHost: "rebound.tenant.example", UpstreamPort: 80},
			}},
	}
	out, _, drops := screenHTTPSet(infra, built, []int64{1}, fakePin)
	if len(out) != 1 {
		t.Fatalf("route must survive: %d drops", len(drops))
	}
	r := out[0]
	if r.UpstreamIP != "app.tenant.example" || r.PinnedSNI != "" {
		t.Errorf("allow-listed origin keeps node-side resolution: dial=%q sni=%q", r.UpstreamIP, r.PinnedSNI)
	}
	if len(r.LocationRules) != 2 || r.LocationRules[0].UpstreamHost != "198.51.100.11" || r.LocationRules[1] != (caddyapi.LocationRule{Path: "/bad", Action: "block"}) {
		t.Errorf("location target must be pinned and the rebound one blocked: %+v", r.LocationRules)
	}
	if r.SSOResolver != "198.51.100.30" {
		t.Errorf("SSO provider must be pinned, got %q", r.SSOResolver)
	}
	if len(drops) != 1 || drops[0].part != "location rule" {
		t.Errorf("want exactly the rebound location rule dropped, got %d", len(drops))
	}
}
