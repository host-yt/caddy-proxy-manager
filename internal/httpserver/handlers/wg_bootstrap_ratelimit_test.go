package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWGBootstrapRateLimit(t *testing.T) {
	rdb := portalTestRedis(t)
	h := &WGBootstrapHandler{RDB: rdb, PerIPPerMin: 2, AppURL: "https://app.example"}
	ctx := t.Context()

	for _, tc := range []struct {
		name, ip string
		legacy   bool
	}{
		{name: "new counter", ip: "192.0.2.91"},
		{name: "counter without expiry", ip: "192.0.2.92", legacy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := "hpg:wgboot:rl:" + tc.ip
			if err := rdb.Del(ctx, key).Err(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rdb.Del(ctx, key).Err() })
			check := func(handler http.HandlerFunc, path string, want int) {
				t.Helper()
				r := httptest.NewRequest(http.MethodGet, path, nil)
				r.RemoteAddr = tc.ip + ":12345"
				w := httptest.NewRecorder()
				handler(w, r)
				if w.Code != want {
					t.Fatalf("%s returned %d, want %d", path, w.Code, want)
				}
			}
			if tc.legacy {
				if err := rdb.Set(ctx, key, h.PerIPPerMin, 0).Err(); err != nil {
					t.Fatal(err)
				}
				check(h.PeerStatus, "/api/wg/status", http.StatusTooManyRequests)
			} else {
				check(h.BootstrapConf, "/api/wg/bootstrap", http.StatusForbidden)
			}
			if ttl, err := rdb.PTTL(ctx, key).Result(); err != nil || ttl <= 0 || ttl > time.Minute {
				t.Fatalf("counter TTL = %v, err = %v; want positive TTL up to one minute", ttl, err)
			}

			// Shorten the active window to detect a subsequent request resetting it.
			const remaining = 10 * time.Second
			if ok, err := rdb.PExpire(ctx, key, remaining).Result(); err != nil || !ok {
				t.Fatalf("shorten expiry: ok = %v, err = %v", ok, err)
			}
			if !tc.legacy {
				check(h.InstallScript, "/api/wg/install.sh", http.StatusOK)
			}
			check(h.PeerStatus, "/api/wg/status", http.StatusTooManyRequests)
			if ttl, err := rdb.PTTL(ctx, key).Result(); err != nil || ttl <= 0 || ttl > remaining {
				t.Fatalf("active TTL = %v, err = %v; want positive TTL up to %v", ttl, err, remaining)
			}
		})
	}
}
