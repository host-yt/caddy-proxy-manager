package routes

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

func screenStreamSet(ctx context.Context, infra *streamguard.InfraTargets, in []caddyapi.StreamRoute) ([]caddyapi.StreamRoute, []streamReject) {
	return (&Service{}).screenOwnedStreamSet(ctx, 1, infra, in, nil, nil)
}

func screenTestInfra(t *testing.T) *streamguard.InfraTargets {
	t.Helper()
	infra := streamguard.New()
	infra.Add("203.0.113.7") // node public IP
	p, err := netip.ParsePrefix("10.66.0.0/24")
	if err != nil {
		t.Fatalf("prefix: %v", err)
	}
	infra.AddPrefix(p)
	return infra
}

func TestStreamDNSBudgetAndRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		prev := tunnelLookup
		t.Cleanup(func() { tunnelLookup = prev })
		var slow, fast atomic.Int32
		tunnelLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			if host == "fast.example" {
				fast.Add(1)
				return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
			}
			slow.Add(1)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2500 * time.Millisecond):
				return nil, errors.New("DNS unavailable")
			}
		}
		// Two batches finish, the third is interrupted, and the last
		// hostname has not yet started when the shared budget expires.
		in := make([]caddyapi.StreamRoute, 0, 3*buildDNSWorkers+3)
		for i := range 3 * buildDNSWorkers {
			r := caddyapi.StreamRoute{ID: int64(i + 1), ListenPort: 5000 + i, UpstreamPort: 80}
			host := fmt.Sprintf("slow-%d.example", i)
			if i%2 == 0 {
				r.UpstreamIP = host
			} else {
				r.Upstreams = []caddyapi.StreamUpstream{{Address: host + ":80"}}
			}
			in = append(in, r)
		}
		in = append(in,
			caddyapi.StreamRoute{ID: 101, ListenPort: 6001, UpstreamIP: "fast.example", UpstreamPort: 80},
			caddyapi.StreamRoute{ID: 102, ListenPort: 6002, Upstreams: []caddyapi.StreamUpstream{{Address: "fast.example:81"}}},
			caddyapi.StreamRoute{ID: 103, ListenPort: 6003, UpstreamIP: "10.0.0.6", UpstreamPort: 80})
		svc := &Service{}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		start := time.Now()
		got, rejected := svc.screenOwnedStreamSet(ctx, 1, streamguard.New(), in, nil, nil)
		if time.Since(start) != buildDNSBudget || ctx.Err() != nil || len(got) != 1 || got[0].ID != 103 ||
			len(rejected) != len(in)-1 || fast.Load() != 0 {
			t.Fatalf("after %v: kept=%+v rejected=%d fast=%d", time.Since(start), got, len(rejected), fast.Load())
		}
		for _, rej := range rejected {
			if !errors.Is(rej.cause, streamguard.ErrUnresolved) {
				t.Fatalf("stream %d would be quarantined: %v", rej.route.ID, rej.cause)
			}
		}
		got, _ = svc.screenOwnedStreamSet(ctx, 1, streamguard.New(), in, nil, nil)
		if slow.Load() != 4*buildDNSWorkers || fast.Load() != 1 || len(got) != 3 ||
			got[0].UpstreamIP != "10.0.0.5" || got[1].Upstreams[0].Address != "10.0.0.5:81" || got[2].ID != 103 {
			t.Fatalf("retry: slow=%d fast=%d kept=%+v", slow.Load(), fast.Load(), got)
		}
	})
}

func TestStreamDNSRetryAdvancesPastSlowSuccesses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		prev := tunnelLookup
		t.Cleanup(func() { tunnelLookup = prev })
		var first, fast atomic.Int32
		tunnelLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			if host == "fast.example" {
				fast.Add(1)
				return []netip.Addr{netip.MustParseAddr("10.0.0.6"), netip.MustParseAddr("100.96.0.7")}, nil
			}
			addrs := []netip.Addr{netip.MustParseAddr("10.0.0.5")}
			if host == "slow-0.example" {
				first.Add(1)
				addrs = append(addrs, netip.MustParseAddr("10.0.0.7"))
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2500 * time.Millisecond):
				return addrs, nil
			}
		}
		in := make([]caddyapi.StreamRoute, 0, 5*buildDNSWorkers+1)
		for i := range 5 * buildDNSWorkers {
			in = append(in, caddyapi.StreamRoute{ID: int64(i + 1), ListenPort: 5000 + i,
				UpstreamIP: fmt.Sprintf("slow-%d.example", i), UpstreamPort: 80})
		}
		in = append(in, caddyapi.StreamRoute{ID: 101, ListenPort: 6001,
			Upstreams: []caddyapi.StreamUpstream{{Address: "fast.example:81"}}})
		svc := &Service{}
		for round := 1; round <= 2; round++ {
			got, _ := svc.screenOwnedStreamSet(t.Context(), 1, streamguard.New(), in, nil, nil)
			if len(got) != round*2*buildDNSWorkers || fast.Load() != 0 || first.Load() != 1 {
				t.Fatalf("round %d: kept=%d first=%d fast=%d", round, len(got), first.Load(), fast.Load())
			}
		}
		// Even a secondary answer from the first build must pass today's deny set.
		infra := streamguard.New()
		infra.Add("10.0.0.7")
		got, rejected := svc.screenOwnedStreamSet(t.Context(), 1, infra, in, nil, nil)
		if first.Load() != 1 || fast.Load() != 1 || len(got) != len(in)-1 || len(rejected) != 1 ||
			rejected[0].route.ID != 1 || errors.Is(rejected[0].cause, streamguard.ErrUnresolved) {
			t.Fatalf("retry: first=%d fast=%d kept=%+v rejected=%+v", first.Load(), fast.Load(), got, rejected)
		}
		if last := got[len(got)-1]; last.ID != 101 || len(last.Upstreams) != 1 || last.Upstreams[0].Address != "10.0.0.6:81" {
			t.Fatalf("last stream: %+v", last)
		}
		// The next drift build and push can refresh only 16 names each.
		// Both must still include the tail, including the pool member.
		for _, build := range []string{"drift", "push"} {
			got, rejected := svc.screenOwnedStreamSet(t.Context(), 1, streamguard.New(), in, nil, nil)
			if first.Load() != 2 || fast.Load() != 1 || len(got) != len(in) || len(rejected) != 0 ||
				got[len(got)-1].Upstreams[0].Address != "10.0.0.6:81" {
				t.Fatalf("%s: first=%d fast=%d kept=%d rejected=%+v", build, first.Load(), fast.Load(), len(got), rejected)
			}
		}
		svc.screenOwnedStreamSet(t.Context(), 1, streamguard.New(), in, nil, nil)
		if fast.Load() != 2 {
			t.Fatal("cached pool member never received its refresh turn")
		}
		// The cached secondary address now belongs to another client.
		owners := &tunnelOwners{peers: map[netip.Addr]int64{netip.MustParseAddr("100.96.0.7"): 2}}
		_, rejected = svc.screenOwnedStreamSet(t.Context(), 1, streamguard.New(), in, owners, map[int64]int64{101: 1})
		if fast.Load() != 2 || len(rejected) != 1 || rejected[0].route.ID != 101 || !errors.Is(rejected[0].cause, ErrForeignTunnel) {
			t.Fatalf("cached pool ownership: fast=%d rejected=%+v", fast.Load(), rejected)
		}
	})
}

func TestSharedStreamDNSChecksEachOwner(t *testing.T) {
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	var calls atomic.Int32
	peer := netip.MustParseAddr("100.96.0.7")
	tunnelLookup = func(context.Context, string) ([]netip.Addr, error) {
		calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("10.0.0.5"), peer}, nil
	}
	pool := []caddyapi.StreamUpstream{{Address: "10.0.0.8:80"}}
	in := []caddyapi.StreamRoute{
		{ID: 1, ListenPort: 5000, UpstreamIP: "shared.example", UpstreamPort: 80},
		{ID: 2, ListenPort: 5001, Upstreams: []caddyapi.StreamUpstream{{Address: "shared.example:81"}}},
		{ID: 3, ListenPort: 5002, UpstreamIP: "shared.example", UpstreamPort: 2019, Upstreams: pool},
		{ID: 4, ListenPort: 5003, UpstreamIP: "shared.example", UpstreamPort: 2019, Upstreams: pool},
	}
	owners := &tunnelOwners{peers: map[netip.Addr]int64{peer: 1}}
	clients := map[int64]int64{1: 1, 2: 2, 3: 1, 4: 2}
	got, rejected := (&Service{}).screenOwnedStreamSet(t.Context(), 1, streamguard.New(), in, owners, clients)
	// Streams 3 and 4 dial only the literal pool, regardless of who owns the stored primary.
	if calls.Load() != 1 || len(got) != 3 || got[0].ID != 1 || got[1].ID != 3 || got[2].ID != 4 ||
		len(rejected) != 1 || rejected[0].route.ID != 2 || !errors.Is(rejected[0].cause, ErrForeignTunnel) {
		t.Fatalf("calls=%d kept=%+v rejected=%+v", calls.Load(), got, rejected)
	}
}

// Legacy rows stored before target screening existed must not be re-emitted by
// boot push, manual resync or drift recovery.
func TestScreenStreamSetQuarantinesLegacyInfraTargets(t *testing.T) {
	infra := screenTestInfra(t)
	in := []caddyapi.StreamRoute{
		{ID: 1, ListenPort: 5000, UpstreamIP: "10.0.0.5", UpstreamPort: 8080},
		{ID: 2, ListenPort: 5001, UpstreamIP: "10.66.0.9", UpstreamPort: 2019}, // node admin API
		{ID: 3, ListenPort: 5002, UpstreamIP: "203.0.113.7", UpstreamPort: 8080},
		{ID: 4, ListenPort: 5003, UpstreamIP: "10.0.0.6", UpstreamPort: 8080,
			Upstreams: []caddyapi.StreamUpstream{{Address: "10.66.0.5:2019", Weight: 1}}},
	}
	kept, rejected := screenStreamSet(context.Background(), infra, in)

	if len(kept) != 1 || kept[0].ID != 1 {
		t.Fatalf("expected only the safe stream to be emitted, got %+v", kept)
	}
	if len(rejected) != 3 {
		t.Fatalf("expected 3 quarantined streams, got %d", len(rejected))
	}
	for _, r := range rejected {
		if r.cause == nil {
			t.Errorf("stream %d quarantined without a reason", r.route.ID)
		}
	}
}

// A destination that only LATER becomes a managed node address is caught at
// emission, not just on write.
func TestScreenStreamSetCatchesNewlyManagedAddress(t *testing.T) {
	in := []caddyapi.StreamRoute{{ID: 7, ListenPort: 5100, UpstreamIP: "198.51.100.20", UpstreamPort: 8080}}

	before := streamguard.New()
	if kept, rejected := screenStreamSet(context.Background(), before, in); len(kept) != 1 || len(rejected) != 0 {
		t.Fatalf("expected the stream to pass before the address was managed, got %d kept", len(kept))
	}

	after := streamguard.New()
	after.Add("198.51.100.20") // the address is now a node
	kept, rejected := screenStreamSet(context.Background(), after, in)
	if len(kept) != 0 || len(rejected) != 1 {
		t.Fatalf("expected the stream to be quarantined once its target became a node, got %d kept", len(kept))
	}
}

func TestScreenStoredStreamHostMatchers(t *testing.T) {
	for _, mode := range []string{"sni", "http_host"} {
		row := func(id int64, port int, names ...string) caddyapi.StreamRoute {
			return caddyapi.StreamRoute{ID: id, ListenPort: port, Protocol: "tcp", MatchMode: mode,
				MatchValues: names, UpstreamIP: "10.0.0.5", UpstreamPort: 80}
		}
		kept, rejected := screenStreamSet(t.Context(), streamguard.New(), []caddyapi.StreamRoute{
			row(1, 5000, "bad host", "ok.example"),
			row(2, 5001),
			row(3, 5002, "DB.example", "db.example"),
			row(4, 5003, "app.example"),
		})
		if len(rejected) != 2 || len(kept) != 2 || kept[0].ID != 3 || kept[1].ID != 4 ||
			len(kept[0].MatchValues) != 1 || kept[0].MatchValues[0] != "db.example" {
			t.Errorf("%s: kept %+v, rejected %+v", mode, kept, rejected)
		}
	}
}
