package streamguard

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"testing"

	_ "modernc.org/sqlite"
)

func TestInfraPublicAddressesRequireApproval(t *testing.T) {
	withResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("unavailable")
	})
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`CREATE TABLE caddy_nodes (public_ip TEXT, public_hostname TEXT, wg_ip TEXT, api_url TEXT, tunnel_subnet TEXT, approved_at TIMESTAMP)`,
		`CREATE TABLE settings ("key" TEXT, value TEXT)`,
		`INSERT INTO caddy_nodes VALUES ('203.0.113.7','edge.example','10.66.0.5','http://agent.example:2021','100.96.0.0/24',NULL)`,
		`INSERT INTO settings VALUES ('certstore.redis_addr','store.example:6380')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for _, approved := range []bool{false, true} {
		if approved {
			if _, err := db.Exec("UPDATE caddy_nodes SET approved_at = CURRENT_TIMESTAMP"); err != nil {
				t.Fatal(err)
			}
		}
		infra, err := LoadInfraTargets(t.Context(), db)
		if err != nil {
			t.Fatal(err)
		}
		for host, denied := range map[string]bool{
			"203.0.113.7": approved, "edge.example": approved,
			"10.66.0.5": true, "agent.example": true, "100.96.0.1": true, "store.example": true,
		} {
			if infra.Blocked(host) != denied {
				t.Errorf("approved=%v: Blocked(%q) should be %v", approved, host, denied)
			}
		}
	}
}

func TestScreenAndPinRetriesUnresolvedHosts(t *testing.T) {
	var answers []netip.Addr
	lookupErr := context.DeadlineExceeded
	withResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		return answers, lookupErr
	})
	infra := testInfra(t)
	pin := func() (string, error) {
		return infra.ScreenAndPinAddress(t.Context(), "origin.example:8080")
	}
	for range 2 {
		if got, err := pin(); got != "" || !errors.Is(err, ErrUnresolved) {
			t.Fatalf("unresolved: got %q, %v", got, err)
		}
		lookupErr = nil
	}
	answers = []netip.Addr{netip.MustParseAddr("203.0.113.7")}
	if _, err := pin(); err == nil || errors.Is(err, ErrUnresolved) {
		t.Fatalf("managed address: %v", err)
	}
	answers = []netip.Addr{netip.MustParseAddr("198.51.100.10")}
	if got, err := pin(); got != "198.51.100.10:8080" || err != nil {
		t.Fatalf("recovered: got %q, %v", got, err)
	}
}

func TestScreenAndPinAddressCanonicalPort(t *testing.T) {
	got, err := New().ScreenAndPinAddress(t.Context(), "10.0.0.5:+80")
	if err != nil || got != "10.0.0.5:80" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func testInfra(t *testing.T) *InfraTargets {
	t.Helper()
	infra := New()
	infra.Add("10.66.0.1")
	infra.Add("203.0.113.7")
	infra.Add("node1.example.com")
	infra.AddURLHost("http://10.66.0.5:2019")
	infra.AddTunnelGateway("100.96.0.0/16")
	p, err := netip.ParsePrefix("10.66.0.0/24")
	if err != nil {
		t.Fatalf("prefix: %v", err)
	}
	infra.AddPrefix(p)
	return infra
}

func TestInfraTargetsHostnameDeny(t *testing.T) {
	infra := testInfra(t)
	if !infra.Blocked("node1.example.com") {
		t.Error("node public hostname should be denied")
	}
	if !infra.Blocked("NODE1.example.com.") {
		t.Error("hostname deny should be case- and trailing-dot-insensitive")
	}
	if infra.Blocked("backend.tenant.example") {
		t.Error("unrelated hostname should not be denied")
	}
}

// withResolver swaps the resolver for the duration of one test.
func withResolver(t *testing.T, fn func(context.Context, string) ([]netip.Addr, error)) {
	t.Helper()
	prev := lookupAddrs
	lookupAddrs = fn
	t.Cleanup(func() { lookupAddrs = prev })
}

// A DNS server that alternates between a safe and an internal answer must not
// get an unvalidated address pinned: validation and pinning share ONE lookup.
func TestScreenAndPinAlternatingDNSAnswers(t *testing.T) {
	infra := testInfra(t)
	calls := 0
	answers := [][]netip.Addr{
		{netip.MustParseAddr("198.51.100.10")},   // first answer: public
		{netip.MustParseAddr("169.254.169.254")}, // second answer: metadata
	}
	withResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		a := answers[min(calls, len(answers)-1)]
		calls++
		return a, nil
	})

	pinned, err := infra.ScreenAndPin(context.Background(), "rebind.example", 8080)
	if err != nil {
		t.Fatalf("expected the first validated answer to be accepted: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected exactly one lookup, got %d", calls)
	}
	if pinned != "198.51.100.10" {
		t.Fatalf("expected the pinned address to come from the validated answer, got %s", pinned)
	}
}

// Every address in the answer set is validated, not just the pinned one.
func TestScreenAndPinRejectsMixedAnswerSet(t *testing.T) {
	infra := testInfra(t)
	withResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("198.51.100.10"),
			netip.MustParseAddr("127.0.0.1"),
		}, nil
	})
	if _, err := infra.ScreenAndPin(context.Background(), "mixed.example", 8080); err == nil {
		t.Error("expected a mixed safe/loopback answer set to be rejected")
	}

	withResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("198.51.100.10"),
			netip.MustParseAddr("10.66.0.9"), // control-plane mesh
		}, nil
	})
	if _, err := infra.ScreenAndPin(context.Background(), "mixed2.example", 8080); err == nil {
		t.Error("expected an answer inside the control-plane mesh to be rejected")
	}
}

func TestScreenAndPinDeniesAdminPort(t *testing.T) {
	infra := testInfra(t)
	if _, err := infra.ScreenAndPin(context.Background(), "192.0.2.10", 2019); err == nil {
		t.Error("port 2019 must be denied everywhere")
	}
}

// An admin endpoint named by hostname on a non-default port must not be
// reachable by its address: the address is denied on that port only, so a
// shared host keeps serving customer backends on its other ports.
func TestAdminURLHostnameDeniedByAddressOnItsPort(t *testing.T) {
	withResolver(t, func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "agent.internal":
			return []netip.Addr{netip.MustParseAddr("172.18.0.5")}, nil
		case "caddy":
			return []netip.Addr{netip.MustParseAddr("172.18.0.6")}, nil
		case "caddy-tls":
			return []netip.Addr{netip.MustParseAddr("172.18.0.7")}, nil
		}
		return nil, errors.New("nxdomain")
	})
	infra := New()
	ctx := context.Background()
	infra.AddAdminURL(ctx, "https://agent.internal:8443")
	infra.AddAdminURL(ctx, "http://unresolvable.internal:9000")
	infra.AddAdminURL(ctx, "http://caddy")
	infra.AddAdminURL(ctx, "HTTPS://caddy-tls")

	if _, err := infra.ScreenAndPin(ctx, "172.18.0.5", 8443); err == nil {
		t.Error("admin endpoint address accepted on its port")
	}
	if _, err := infra.ScreenAndPin(ctx, "::ffff:172.18.0.5", 8443); err == nil {
		t.Error("v4-mapped admin endpoint address accepted")
	}
	if err := infra.ScreenHTTPBackend(ctx, "172.18.0.5", 8443); err == nil {
		t.Error("HTTP backend on the admin endpoint accepted")
	}
	if _, err := infra.ScreenAndPin(ctx, "172.18.0.5", 8080); err != nil {
		t.Errorf("other port on the shared host refused: %v", err)
	}
	// No port in the URL: the scheme default (80/443) is the one dialed.
	for _, ap := range []struct {
		ip   string
		port int
	}{{"172.18.0.6", 80}, {"172.18.0.7", 443}} {
		if _, err := infra.ScreenAndPin(ctx, ap.ip, ap.port); err == nil {
			t.Errorf("admin endpoint %s accepted on its default port %d", ap.ip, ap.port)
		}
	}
	if _, err := infra.ScreenAndPin(ctx, "172.18.0.6", 8080); err != nil {
		t.Errorf("other port on the default-port admin host refused: %v", err)
	}
	if !infra.Blocked("unresolvable.internal") || !infra.Blocked("agent.internal") {
		t.Error("admin hostnames must stay denied by name")
	}
}

func TestAddressCheckCoversEveryAnswer(t *testing.T) {
	peer := netip.MustParseAddr("100.96.0.3")
	withResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.8"), peer}, nil
	})
	denied := errors.New("unassigned")
	base := testInfra(t)
	scoped := base.WithAddressCheck(func(addr netip.Addr) error {
		if addr == peer {
			return denied
		}
		return nil
	})
	ctx := context.Background()
	if _, err := scoped.ScreenAndPinAddress(ctx, "origin.example:80"); !errors.Is(err, denied) {
		t.Fatalf("stream screen = %v", err)
	}
	if _, err := base.ScreenAndPin(ctx, "origin.example", 80); err != nil {
		t.Fatalf("shared screen changed: %v", err)
	}
}

func TestAddCertStore(t *testing.T) {
	g := New()
	g.addCertStore(context.Background(), "10.9.0.5:6380")
	g.addCertStore(context.Background(), "certstore.invalid:6380")
	for _, tc := range []struct {
		host    string
		port    int
		blocked bool
	}{
		{"10.9.0.5", 6380, true},
		{"10.9.0.5", 8080, false},
		{"certstore.invalid", 80, true},
	} {
		if err := g.ScreenTarget(tc.port, tc.host); (err != nil) != tc.blocked {
			t.Errorf("%s:%d err = %v, want blocked=%v", tc.host, tc.port, err, tc.blocked)
		}
	}
}
