package streamguard

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"testing"

	_ "modernc.org/sqlite"
)

func streamInfraDB(t *testing.T, apiURL string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	for _, stmt := range []string{
		`CREATE TABLE caddy_nodes (public_ip TEXT, wg_ip TEXT, api_url TEXT, public_hostname TEXT, tunnel_subnet TEXT, approved_at TIMESTAMP)`,
		`CREATE TABLE settings ("key" TEXT, value TEXT)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("INSERT INTO caddy_nodes (api_url, public_hostname, approved_at) VALUES (?, ?, CURRENT_TIMESTAMP)", apiURL, "public.example"); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestLoadStreamInfraTargetsScreensResolvedInfrastructure(t *testing.T) {
	t.Setenv("CADDY_ADMIN_URL", "http://panel-admin.example:2043")
	t.Setenv("APP_INTERNAL_HOST", "")
	db := streamInfraDB(t, "https://node-admin.example")
	if _, err := db.Exec("INSERT INTO caddy_nodes (api_url, public_hostname) VALUES ('http://192.0.2.100:2019', 'pending.example')"); err != nil {
		t.Fatal(err)
	}

	withResolver(t, func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "node-admin.example":
			return []netip.Addr{netip.MustParseAddr("10.0.0.8"), netip.MustParseAddr("2001:db8::8")}, nil
		case "panel-admin.example":
			return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
		case "public.example", "alias.example":
			return []netip.Addr{netip.MustParseAddr("203.0.113.8")}, nil
		default:
			return nil, errors.New("unexpected lookup")
		}
	})
	ctx := context.Background()
	infra, err := LoadStreamInfraTargets(ctx, db, "tcp6/[::]:2020")
	if err != nil {
		t.Fatal(err)
	}
	if !infra.Blocked("pending.example") {
		t.Fatal("pending node's recorded name must remain denied")
	}
	for _, host := range []string{"10.0.0.8", "::ffff:10.0.0.8", "2001:db8::8", "10.0.0.9", "203.0.113.8"} {
		if err := infra.ScreenTarget(8443, host); err == nil {
			t.Errorf("accepted protected literal %s", host)
		}
	}
	for _, addr := range []string{"alias.example:443", "[2001:db8::8]:443", "10.0.0.12:2020", "10.0.0.12:2019"} {
		if _, err := infra.ScreenAndPinAddress(ctx, addr); err == nil {
			t.Errorf("accepted protected destination %s", addr)
		}
	}
	if got, err := infra.ScreenAndPinAddress(ctx, "10.0.0.12:443"); err != nil || got != "10.0.0.12:443" {
		t.Fatalf("ordinary private destination: %q, %v", got, err)
	}
}

func TestLoadStreamInfraTargetsFailsClosed(t *testing.T) {
	t.Setenv("CADDY_ADMIN_URL", "unix:///sockets/caddy-admin.sock")
	t.Setenv("APP_INTERNAL_HOST", "")
	db := streamInfraDB(t, "http://missing.example:2021")
	withResolver(t, func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "public.example" {
			return []netip.Addr{netip.MustParseAddr("203.0.113.8")}, nil
		}
		return nil, errors.New("DNS unavailable")
	})
	ctx := context.Background()
	socket := "unix//sockets/caddy-admin.sock|0666"
	if infra, err := LoadStreamInfraTargets(ctx, db, socket); infra != nil || err == nil {
		t.Fatalf("unresolved admin endpoint: %v, %v", infra, err)
	}
	if _, err := db.Exec("UPDATE caddy_nodes SET api_url = ?", "unix:///sockets/node-admin.sock"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStreamInfraTargets(ctx, db, socket); err != nil {
		t.Fatalf("socket endpoints must not need DNS: %v", err)
	}
	if infra, err := LoadStreamInfraTargets(ctx, db, "tcp/:0"); infra != nil || err == nil {
		t.Fatalf("unknown admin port: %v, %v", infra, err)
	}
}
