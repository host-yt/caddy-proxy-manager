package handlers

import (
	"net/http/httptest"
	"testing"
	"time"
)

// A counter left without a TTL (INCR landed, EXPIRE did not) used to lock its
// IP out of the bootstrap endpoints for good. The next hit must heal it.
func TestWGBootstrapRateLimitHealsCounterWithoutTTL(t *testing.T) {
	rdb := portalTestRedis(t)
	ctx := t.Context()
	const ip = "192.0.2.135"
	key := "hpg:wgboot:rl:" + ip
	t.Cleanup(func() { _ = rdb.Del(ctx, key).Err() })
	if err := rdb.Set(ctx, key, 5, 0).Err(); err != nil {
		t.Fatal(err)
	}
	h := &WGBootstrapHandler{RDB: rdb, PerIPPerMin: 5}
	r := httptest.NewRequest("GET", "/api/wg/status", nil)
	r.RemoteAddr = ip + ":1234"
	if !h.rateLimited(r) {
		t.Fatal("counter over the limit did not rate limit")
	}
	if ttl, err := rdb.TTL(ctx, key).Result(); err != nil || ttl <= 0 || ttl > time.Minute {
		t.Fatalf("TTL = %v (err %v), want (0, 1m]", ttl, err)
	}
}
