package routes

import (
	"cmp"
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
		claim    bool // unreviewed legacy claim
		token    string
		from     string // status before the check; default pending_dns
	}{
		{"proxied and verified goes live", 1, dns.ErrProxied, false, 1, false, "", ""},
		{"proxied and unverified is held", 0, dns.ErrProxied, true, 0, false, "", ""},
		{"foreign address is held", 1, dns.ErrDNSMismatch, true, 0, false, "", ""},
		{"proxied legacy claim is held", 1, dns.ErrProxied, true, 0, true, "", ""},
		{"retried legacy claim is held", 1, dns.ErrProxied, true, 0, true, "", "pending_ssl"},
		{"direct legacy claim goes live", 1, nil, false, 0, true, "", ""},
		{"re-proven legacy claim goes live", 1, dns.ErrProxied, false, 1, true, "tok", ""},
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
			from := cmp.Or(tc.from, "pending_dns")
			if _, err := db.Exec("UPDATE routes SET status=?, domain_verified=? WHERE id=?", from, tc.verified, routeID); err != nil {
				t.Fatal(err)
			}
			if tc.claim {
				if _, err := db.Exec("UPDATE routes SET verify_token=? WHERE id=?", tc.token, routeID); err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec(`INSERT INTO route_domain_legacy_claims (route_id, prior_status, proof_reset, review_required)
					VALUES (?, 'pending_dns', 0, 1)`, routeID); err != nil {
					t.Fatal(err)
				}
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
