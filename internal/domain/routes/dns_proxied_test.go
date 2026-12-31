package routes

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/dns"
)

// Behind Cloudflare only proven ownership lets a route go live.
func TestAdvanceRouteBehindCloudflare(t *testing.T) {
	for _, tc := range []struct {
		name     string
		verified int
		check    error
		pending  bool
		proxied  int
	}{
		{"proxied and verified goes live", 1, dns.ErrProxied, false, 1},
		{"proxied and unverified is held", 0, dns.ErrProxied, true, 0},
		{"foreign address is held", 1, dns.ErrDNSMismatch, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := dnsCheck
			dnsCheck = func(context.Context, string, string, string) error { return tc.check }
			t.Cleanup(func() { dnsCheck = prev })
			node := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			t.Cleanup(node.Close)
			db := newPushTestDB(t)
			nodeID := seedNodeAndRoute(t, db, node.URL, "cf.example.com")
			var routeID int64
			if err := db.QueryRow("SELECT id FROM routes WHERE caddy_node_id=?", nodeID).Scan(&routeID); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec("UPDATE routes SET status='pending_dns', domain_verified=? WHERE id=?", tc.verified, routeID); err != nil {
				t.Fatal(err)
			}
			svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
			svc.advanceRoute(t.Context(), routeID)
			var status string
			var proxied int
			if err := db.QueryRow("SELECT status, dns_proxied FROM routes WHERE id=?", routeID).Scan(&status, &proxied); err != nil {
				t.Fatal(err)
			}
			if (status == "pending_dns") != tc.pending || proxied != tc.proxied {
				t.Fatalf("status=%q dns_proxied=%d", status, proxied)
			}
		})
	}
}
