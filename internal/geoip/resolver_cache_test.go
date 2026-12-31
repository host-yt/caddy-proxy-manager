package geoip

import (
	"fmt"
	"net"
	"testing"
)

type stubDB struct{}

func (stubDB) Lookup(_ net.IP, result any) error {
	result.(*geoRecord).Country.IsoCode = "PL"
	return nil
}
func (stubDB) Close() error { return nil }

// Visitor addresses are attacker-chosen, so the cache must not grow with them.
func TestResolverCacheIsBounded(t *testing.T) {
	r := &Resolver{db: stubDB{}, cache: make(map[string]string)}
	for i := range maxCachedIPs + 1000 {
		if code := r.LookupISO2(fmt.Sprintf("2001:db8::%x:%x", i>>16, i&0xffff)); code != "PL" {
			t.Fatalf("lookup %d: %q", i, code)
		}
	}
	if len(r.cache) > maxCachedIPs {
		t.Fatalf("cache holds %d addresses, limit %d", len(r.cache), maxCachedIPs)
	}
}
