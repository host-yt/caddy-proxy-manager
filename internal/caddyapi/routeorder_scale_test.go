package caddyapi

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// The shape-bucketed overlap search must join exactly the groups that the
// pairwise HostsOverlap definition joins.
func TestUnionOverlappingHostsMatchesPairwise(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	labels := []string{"*", "*", "a", "b", "c"}
	for round := 0; round < 3000; round++ {
		var hosts []string
		seen := map[string]bool{}
		for i := 0; i < 2+rng.Intn(9); i++ {
			h := labels[rng.Intn(len(labels))]
			for j := rng.Intn(3); j > 0; j-- {
				h += "." + labels[rng.Intn(len(labels))]
			}
			if rng.Intn(60) == 0 {
				h = "x*." + h // unmodellable
			}
			if !seen[h] {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
		groups := func(join func(union func(a, b string))) map[string]string {
			parent := map[string]string{}
			for _, h := range hosts {
				parent[h] = h
			}
			join(func(a, b string) {
				pa, pb := parent[a], parent[b]
				for _, h := range hosts {
					if parent[h] == pb {
						parent[h] = pa
					}
				}
			})
			return parent
		}
		want := groups(func(union func(a, b string)) {
			for i, a := range hosts {
				for _, b := range hosts[i+1:] {
					if HostsOverlap(a, b) {
						union(a, b)
					}
				}
			}
		})
		got := groups(func(union func(a, b string)) { unionOverlappingHosts(hosts, union) })
		for _, a := range hosts {
			for _, b := range hosts {
				if (want[a] == want[b]) != (got[a] == got[b]) {
					t.Fatalf("hosts %v: %q and %q joined=%v, want %v", hosts, a, b, got[a] == got[b], want[a] == want[b])
				}
			}
		}
	}
}

// Every push and drift check orders the whole node, so a pairwise host
// comparison makes a large node miss its push deadline forever. The bound is
// loose on purpose: the quadratic version needs minutes here.
func TestEmissionOrderScalesToLargeNodes(t *testing.T) {
	routes := make([]Route, 0, 20001)
	for i := 0; i < 20000; i++ {
		routes = append(routes, Route{ID: fmt.Sprint(i), Hosts: []string{fmt.Sprintf("h%d.example.com", i)}})
	}
	routes = append(routes, Route{ID: "w", Hosts: []string{"*.example.com"}})
	start := time.Now()
	order := EmissionOrder(routes)
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("ordering %d routes took %s", len(routes), took)
	}
	if order[len(order)-1] != 20000 {
		t.Fatalf("wildcard must stay last, got route %d", order[len(order)-1])
	}
}
