package streamguard

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// HPG-SEC-001: the three HTTP upstream paths share this screener, so the whole
// policy is asserted here once.
func TestScreenHTTPBackend(t *testing.T) {
	infra := testInfra(t)
	lookupAddrs = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "rebind.example.com":
			return []netip.Addr{netip.MustParseAddr("198.51.100.9"), netip.MustParseAddr("127.0.0.1")}, nil
		case "sneaky.example.com":
			return []netip.Addr{netip.MustParseAddr("10.66.0.4")}, nil // control mesh
		case "origin.example.com":
			return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	t.Cleanup(func() {
		lookupAddrs = func(ctx context.Context, host string) ([]netip.Addr, error) { return nil, errors.New("disabled") }
	})

	cases := []struct {
		name    string
		host    string
		port    int
		wantErr bool
	}{
		{"caddy admin api port", "198.51.100.10", 2019, true},
		{"loopback literal", "127.0.0.1", 8080, true},
		{"cloud metadata", "169.254.169.254", 80, true},
		{"node public ip", "203.0.113.7", 8080, true},
		{"control mesh member", "10.66.0.9", 8080, true},
		{"node hostname", "node1.example.com", 8080, true},
		{"tunnel gateway", "100.96.0.1", 8080, true},
		{"hostname resolving to node mesh", "sneaky.example.com", 8080, true},
		{"multi-record with loopback", "rebind.example.com", 8080, true},
		{"customer rfc1918 origin", "10.0.0.5", 8080, false},
		{"customer tunnel peer", "100.96.7.20", 8080, false},
		{"public origin", "origin.example.com", 443, false},
		{"empty host", "", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := infra.ScreenHTTPBackend(context.Background(), tc.host, tc.port)
			if tc.wantErr != (err != nil) {
				t.Fatalf("ScreenHTTPBackend(%q,%d) = %v, wantErr=%v", tc.host, tc.port, err, tc.wantErr)
			}
		})
	}

	// An unresolvable name is a distinct, tolerable outcome for callers whose
	// target is resolved node-side; everything else is a hard block.
	err := infra.ScreenHTTPBackend(context.Background(), "only-on-the-node", 8080)
	if !errors.Is(err, ErrUnresolved) {
		t.Fatalf("unresolvable host: got %v, want ErrUnresolved", err)
	}
	if err := infra.ScreenHTTPTargetLiteral("only-on-the-node", 8080); err != nil {
		t.Fatalf("literal screen must not resolve: %v", err)
	}
	if err := infra.ScreenHTTPTargetLiteral("node1.example.com", 8080); err == nil {
		t.Fatal("literal screen must still deny a node hostname")
	}
}

// Only the pool's driver is needed. No connection is opened.
func infraTestPool(t *testing.T, driver, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// The deny set must also carry the services the panel itself talks to, by
// service name - a tenant route to "caddy" would reach the admin API vhost.
func TestEnvInfraDeniesControlPlaneServices(t *testing.T) {
	withResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("unavailable")
	})
	t.Setenv("CADDY_ADMIN_URL", "http://caddy:2019")
	t.Setenv("APP_INTERNAL_HOST", "app")
	t.Setenv("DB_HOST", "mariadb")
	t.Setenv("REDIS_ADDR", "redis:6379")
	db := infraTestPool(t, "mysql", "")
	infra := New()
	infra.addEnvInfra(t.Context(), db)
	for _, h := range []string{"caddy", "app", "mariadb", "redis"} {
		if !infra.Blocked(h) {
			t.Errorf("%q must be denied", h)
		}
	}
	// A DB on a shared LAN box must not take the whole host out of service.
	t.Setenv("DB_HOST", "192.168.1.10")
	shared := New()
	shared.addEnvInfra(t.Context(), db)
	if shared.Blocked("192.168.1.10") {
		t.Error("a bare DB IP must not deny the whole host")
	}
}

func TestWizardMySQLReservationUsesPoolEndpoint(t *testing.T) {
	t.Setenv("DB_HOST", "mariadb")
	t.Setenv("DB_PORT", "3306")
	t.Setenv("APP_INTERNAL_HOST", "app")
	t.Setenv("REDIS_ADDR", "redis:6379")
	t.Setenv("CADDY_ADMIN_URL", "")
	withResolver(t, func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "mariadb":
			return []netip.Addr{netip.MustParseAddr("172.18.0.3")}, nil
		case "wizard-db":
			return []netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil
		}
		return nil, errors.New("unavailable")
	})
	// Use the same DSN builder and pool as wizard setup and reconnect, without dialing.
	dsn := installstate.BuildDSN(installstate.DBState{Host: "wizard-db", Port: 3307, Name: "panel"}, "")
	db, err := store.NewMySQLPool(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ctx := t.Context()
	infra := New()
	infra.addEnvInfra(ctx, db)
	for _, tc := range []struct {
		host string
		port int
		deny bool
	}{
		{"mariadb", 3306, false},
		{"172.18.0.3", 3306, false},
		{"wizard-db", 3307, true},
		{"wizard-db", 9000, true},
		{"10.0.0.2", 3307, true},
		{"10.0.0.2", 3306, false},
	} {
		_, streamErr := infra.ScreenAndPin(ctx, tc.host, tc.port)
		httpErr := infra.ScreenHTTPBackend(ctx, tc.host, tc.port)
		if (streamErr != nil) != tc.deny || (httpErr != nil) != tc.deny {
			t.Errorf("%s:%d: deny=%v, stream=%v HTTP=%v", tc.host, tc.port, tc.deny, streamErr, httpErr)
		}
	}
}

func TestSQLiteAllowsUnrelatedMariaDBBackend(t *testing.T) {
	// A wizard install can leave the environment at its MySQL defaults.
	for _, k := range []string{"DB_DRIVER", "DB_HOST", "DB_PORT", "APP_INTERNAL_HOST", "REDIS_ADDR", "CADDY_ADMIN_URL"} {
		t.Setenv(k, "")
	}
	addr := netip.MustParseAddr("172.18.0.3")
	withResolver(t, func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "mariadb" {
			return []netip.Addr{addr}, nil
		}
		return nil, errors.New("unavailable")
	})
	ctx := t.Context()
	infra := New()
	infra.addEnvInfra(ctx, infraTestPool(t, "sqlite", ":memory:"))
	for _, host := range []string{"mariadb", addr.String()} {
		if pin, err := infra.ScreenAndPin(ctx, host, 3306); err != nil || pin != addr.String() {
			t.Errorf("stream backend %s: pin=%q err=%v", host, pin, err)
		}
		if err := infra.ScreenHTTPBackend(ctx, host, 3306); err != nil {
			t.Errorf("HTTP backend %s: %v", host, err)
		}
	}
	if !infra.Blocked("app") || !infra.Blocked("redis") {
		t.Error("SQLite still needs panel and Redis reservations")
	}
}

func TestMySQLSocketReservesNoTCPBackend(t *testing.T) {
	t.Setenv("DB_HOST", "mariadb")
	t.Setenv("DB_PORT", "3306")
	t.Setenv("APP_INTERNAL_HOST", "app")
	t.Setenv("REDIS_ADDR", "redis:6379")
	t.Setenv("CADDY_ADMIN_URL", "")
	withResolver(t, func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("unavailable")
	})
	db, err := store.NewMySQLPool("unix(/run/mysql.sock)/panel")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	infra := New()
	infra.addEnvInfra(t.Context(), db)
	if infra.Blocked("mariadb") {
		t.Error("Unix socket pool reserved the environment's MySQL host")
	}
}

func TestEnvInfraDeniesPanelWithoutEnv(t *testing.T) {
	for _, k := range []string{"APP_INTERNAL_HOST", "APP_INTERNAL_PORT", "DB_HOST", "DB_PORT", "REDIS_ADDR", "CADDY_ADMIN_URL"} {
		t.Setenv(k, "")
	}
	withResolver(t, func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "app":
			return []netip.Addr{netip.MustParseAddr("172.18.0.2"), netip.MustParseAddr("fd00::2")}, nil
		case "mariadb":
			return []netip.Addr{netip.MustParseAddr("172.18.0.3")}, nil
		case "redis":
			return []netip.Addr{netip.MustParseAddr("172.18.0.4")}, nil
		}
		return nil, errors.New("unavailable")
	})
	ctx := t.Context()
	db := infraTestPool(t, "mysql", "")
	infra := New()
	infra.addEnvInfra(ctx, db)
	check := func(host string, port int, deny bool) {
		t.Helper()
		_, pinErr := infra.ScreenAndPin(ctx, host, port)
		for _, err := range []error{pinErr, infra.ScreenTarget(port, host), infra.ScreenHTTPBackend(ctx, host, port)} {
			if (err != nil) != deny {
				t.Errorf("host %s port %d: deny=%v, got %v", host, port, deny, err)
			}
		}
	}
	check("app", 8080, true)
	for ip, port := range map[string]int{"172.18.0.2": 8080, "fd00::2": 8080, "::ffff:172.18.0.3": 3306, "172.18.0.4": 6379} {
		check(ip, port, true)
		check(ip, 9000, false)
	}
	t.Setenv("APP_INTERNAL_PORT", "8081")
	t.Setenv("DB_HOST", "10.0.0.2")
	t.Setenv("DB_PORT", "3307")
	t.Setenv("REDIS_ADDR", "[fd00::3]:6380")
	infra = New()
	infra.addEnvInfra(ctx, db)
	check("172.18.0.2", 8081, true)
	check("172.18.0.2", 8080, false)
	check("10.0.0.2", 3307, true)
	check("10.0.0.2", 3306, false)
	check("fd00::3", 6380, true)
	check("fd00::3", 6379, false)
}

// The address the screen approved is the address the caller must dial:
// handing the name onward lets a later answer point somewhere else.
func TestPinHTTPBackend(t *testing.T) {
	infra := testInfra(t)
	lookupAddrs = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "dual.example.com":
			return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("203.0.113.8")}, nil
		case "multi.example.com": // unsorted on purpose: the pin must be stable
			return []netip.Addr{netip.MustParseAddr("198.51.100.9"), netip.MustParseAddr("198.51.100.10")}, nil
		case "sneaky.example.com":
			return []netip.Addr{netip.MustParseAddr("10.66.0.4")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	t.Cleanup(func() {
		lookupAddrs = func(ctx context.Context, host string) ([]netip.Addr, error) { return nil, errors.New("disabled") }
	})

	for v6, want := range map[bool]string{false: "203.0.113.8", true: "2001:db8::1"} {
		got, err := infra.WithIPv6Preference(v6).PinHTTPBackend(context.Background(), "dual.example.com", 443)
		if err != nil || got != want {
			t.Fatalf("prefer IPv6=%t: got %q err=%v want %q", v6, got, err, want)
		}
	}
	got, err := infra.PinHTTPBackend(context.Background(), "multi.example.com", 443)
	if err != nil || got != "198.51.100.10" {
		t.Fatalf("PinHTTPBackend = %q, %v; want the lowest screened address", got, err)
	}
	if got, err := infra.PinHTTPBackend(context.Background(), "10.0.0.5", 8080); err != nil || got != "10.0.0.5" {
		t.Fatalf("literal must pass through unchanged: %q %v", got, err)
	}
	if _, err := infra.PinHTTPBackend(context.Background(), "sneaky.example.com", 8080); err == nil {
		t.Fatal("a name resolving into the control plane must not yield a pin")
	}
	if _, err := infra.PinHTTPBackend(context.Background(), "only-on-the-node", 8080); !errors.Is(err, ErrUnresolved) {
		t.Fatalf("unresolvable name: got %v, want ErrUnresolved", err)
	}
}
