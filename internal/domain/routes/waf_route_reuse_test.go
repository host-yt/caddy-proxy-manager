package routes

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
)

// TestCreate_ReusedRouteIDDropsRetiredWAFRows: SQLite hands a deleted route's
// ID to the next route. Its WAF history and route-scoped suppressions must not
// carry over to the new route (and its possibly different owner).
func TestCreate_ReusedRouteIDDropsRetiredWAFRows(t *testing.T) {
	db := newPushTestDB(t)
	seedCapacityFixture(t, db, 10)
	ctx := context.Background()
	bg, cancel := context.WithCancel(ctx)
	cancel()
	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), BgCtx: bg}
	create := func(domain string) int64 {
		t.Helper()
		id, err := svc.Create(ctx, 0, CreateInput{ServiceID: 1, UpstreamPort: 10001, Domain: domain})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	oldID := create("old.example")
	for _, q := range []string{
		`INSERT INTO waf_events (route_id, ts, severity, rule_id, action, host, uri)
		   VALUES (?, CURRENT_TIMESTAMP, 'critical', '942100', 'blocked', 'old.example', '/x')`,
		`INSERT INTO waf_rule_suppressions (rule_id, route_id, created_by) VALUES ('942100', ?, 1)`,
	} {
		if _, err := db.Exec(q, oldID); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Delete(ctx, 0, oldID); err != nil {
		t.Fatal(err)
	}
	newID := create("new.example")
	if newID != oldID {
		t.Skipf("route ID not reused (%d -> %d); nothing to check on this driver", oldID, newID)
	}

	var events, sups, kept int
	_ = db.QueryRow(`SELECT COUNT(*) FROM waf_events WHERE route_id = ?`, newID).Scan(&events)
	_ = db.QueryRow(`SELECT COUNT(*) FROM waf_rule_suppressions WHERE route_id = ?`, newID).Scan(&sups)
	_ = db.QueryRow(`SELECT COUNT(*) FROM waf_events`).Scan(&kept)
	if events != 0 || sups != 0 {
		t.Errorf("new route %d inherited %d waf events and %d suppressions; want 0", newID, events, sups)
	}
	if kept != 1 {
		t.Errorf("retired history rows = %d; want 1 (detached, not deleted)", kept)
	}
}

func TestCreateReusedRouteDropsRetiredData(t *testing.T) {
	for _, path := range []string{"delete", "evict", "legacy"} {
		t.Run(path, func(t *testing.T) {
			db := newPushTestDB(t)
			seedCapacityFixture(t, db, 10)
			ctx := t.Context()
			svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := db.Exec(q, args...); err != nil {
					t.Fatal(err)
				}
			}
			exec(`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'b@example.test', 'x', 'client')`)
			exec(`INSERT INTO clients (id, user_id) VALUES (2, 2)`)
			exec(`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
			      VALUES (2, 2, 'second', '10.9.9.8', 10000, 20000, 1, 1)`)
			create := func(owner int64, domain string, port int) int64 {
				t.Helper()
				id, err := svc.Create(ctx, owner, CreateInput{
					ServiceID: owner, UpstreamPort: port, Domain: domain, Disabled: true,
				})
				if err != nil {
					t.Fatal(err)
				}
				return id
			}
			// Create the winning claim first so the losing claim has the highest ID.
			var winner int64
			if path == "evict" {
				winner = create(2, "shared.example", 10002)
			}
			id := create(1, "shared.example", 10001)
			exec("INSERT INTO route_basic_auth_users (route_id, username, bcrypt_hash) VALUES (?, 'old', 'x')", id)
			exec("INSERT INTO route_alias_legacy_claims (route_id, aliases) VALUES (?, 'old.example')", id)
			exec("INSERT INTO host_access_log (route_id, ts) VALUES (?, CURRENT_TIMESTAMP)", id)
			exec("INSERT INTO log_rollups (route_id, bucket_start) VALUES (?, CURRENT_TIMESTAMP)", id)
			exec(`INSERT INTO manual_certs (route_id, cert_pem, key_pem_enc, chain_pem, sans, not_before, not_after)
			      VALUES (?, 'cert', 'key', '', '[]', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`, id)
			check := func(table string) {
				t.Helper()
				var n int
				//nolint:gosec // Callers supply only literal fixture table names.
				if err := db.QueryRow("SELECT COUNT(*) FROM "+table+" WHERE route_id = ?", id).Scan(&n); err != nil || n != 0 {
					t.Fatalf("%s still linked: %d, %v", table, n, err)
				}
			}
			switch path {
			case "delete":
				if err := svc.Delete(ctx, 1, id); err != nil {
					t.Fatal(err)
				}
			case "evict":
				prev := txtContains
				t.Cleanup(func() { txtContains = prev })
				txtContains = func(context.Context, string, string) bool { return true }
				if err := svc.VerifyDNS(ctx, 2, winner); err != nil {
					t.Fatal(err)
				}
			case "legacy":
				exec("DELETE FROM routes WHERE id = ?", id)
			}
			if path != "legacy" {
				check("route_basic_auth_users")
				check("route_alias_legacy_claims")
				check("manual_certs")
			}
			if got := create(2, "replacement.example", 10001); got != id {
				t.Fatalf("replacement route = %d, want %d", got, id)
			}
			for _, table := range []string{"route_basic_auth_users", "route_alias_legacy_claims", "manual_certs", "host_access_log", "log_rollups"} {
				check(table)
			}
			var kept int
			if err := db.QueryRow("SELECT COUNT(*) FROM manual_certs WHERE route_id IS NULL").Scan(&kept); err != nil || kept != 1 {
				t.Fatalf("detached certificates = %d, %v", kept, err)
			}
			built := make([]caddyapi.Route, 1)
			if err := svc.attachBasicAuthUsers(ctx, built, []int64{id}); err != nil || len(built[0].BasicAuthUsers) != 0 {
				t.Fatalf("replacement basic auth: %v, %v", built[0].BasicAuthUsers, err)
			}
		})
	}
}
