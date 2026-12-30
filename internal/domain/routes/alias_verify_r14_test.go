package routes

import (
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

// FINDING 1 (r14): migration 00138 drops the 00136 backfill, so the panel has
// to know which aliases are still owed a proof - that is what drives the
// automatic re-check and the operator report.
func TestUnprovenHosts(t *testing.T) {
	cases := []struct {
		name, aliases, verified, want string
	}{
		{"nothing proven", "a.example,b.example", "", "a.example,b.example"},
		{"partially proven", "a.example,b.example", "a.example", "b.example"},
		{"all proven", "a.example,b.example", "b.example,a.example", ""},
		{"proof for a removed alias", "a.example", "a.example,gone.example", ""},
		{"whitespace and case", "A.Example , b.example", "a.example", "b.example"},
	}
	for _, tc := range cases {
		if got := strings.Join(unprovenHosts(tc.aliases, tc.verified), ","); got != tc.want {
			t.Errorf("%s: unprovenHosts = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// migratedSQLite gives the test the real schema without needing TEST_DB_DSN.
func migratedSQLite(t *testing.T) *sql.DB {
	t.Helper()
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "r14.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// FINDING 2 (r14): bulk retry_ssl could park an unverified route in a serving
// status. The emission query must refuse it regardless of how it got there,
// so an unowned hostname never lands in a Caddy host matcher.
func TestBuildRoutesSkipsUnverifiedDomain(t *testing.T) {
	db := migratedSQLite(t)
	ctx := context.Background()
	for _, s := range []string{
		`INSERT INTO node_groups (id, name) VALUES (1, 'g1')`,
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES (1, 'edge1', 'http://n1:2019', 1, 1)`,
		`INSERT INTO plans (id, name, node_group_id) VALUES (1, 'p1', 1)`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		   VALUES (1, 1, 'svc', '10.0.0.9', 1, 65535, 1, 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme,
		   ssl_enabled, status, kind, domain_verified)
		   VALUES (10, 1, 1, 'owned.example', 8080, 'http', 1, 'pending_ssl', 'proxy', 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme,
		   ssl_enabled, status, kind, domain_verified)
		   VALUES (11, 1, 1, 'victim.example', 8080, 'http', 1, 'pending_ssl', 'proxy', 0)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default()}
	_, ids, err := svc.buildRoutesForNode(ctx, 1)
	if err != nil {
		t.Fatalf("buildRoutesForNode: %v", err)
	}
	got := map[int64]bool{}
	for _, id := range ids {
		got[id] = true
	}
	if !got[10] {
		t.Error("verified route was dropped from the node config")
	}
	if got[11] {
		t.Error("unverified route reached the Caddy host matcher")
	}
}

// routes that never leave the first page (fully proven, or
// never provable) must not starve pending aliases on later routes.
func TestRecheckPendingAliasesPagesPastFirstBatch(t *testing.T) {
	db := migratedSQLite(t)
	oldBatch, oldTXT := aliasRecheckBatch, aliasTXTContains
	aliasRecheckBatch = 1
	aliasTXTContains = func(_ context.Context, name, _ string) bool { return name == "_hpg-verify.late.example" }
	t.Cleanup(func() { aliasRecheckBatch, aliasTXTContains = oldBatch, oldTXT })

	for _, s := range []string{
		`INSERT INTO node_groups (id, name) VALUES (1, 'g1')`,
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES (1, 'edge1', 'http://n1:2019', 1, 1)`,
		`INSERT INTO plans (id, name, node_group_id) VALUES (1, 'p1', 1)`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		   VALUES (1, 1, 'svc', '10.0.0.9', 1, 65535, 1, 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme, status, kind,
		   aliases, aliases_verified, verify_token)
		   VALUES (10, 1, 1, 'a.example', 8080, 'http', 'active', 'proxy', 'done.example', 'done.example', 'tok'),
		          (11, 1, 1, 'b.example', 8080, 'http', 'active', 'proxy', 'never.example', '', 'tok'),
		          (12, 1, 1, 'c.example', 8080, 'http', 'active', 'proxy', 'late.example', '', 'tok')`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	// Long debounce: an immediate background push would race the reads below on SQLite.
	svc := &Service{DB: db, Logger: slog.Default(), PushDebounceMs: 3_600_000}
	svc.RecheckPendingAliases(context.Background())
	var got string
	if err := db.QueryRow(`SELECT COALESCE(aliases_verified,'') FROM routes WHERE id = 12`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "late.example" {
		t.Fatalf("route 12 alias not verified past the first batch: %q", got)
	}
}

// An alias proof must not put a hostname on this route while another tenant's
// verified route serves it, nor restore proof for an alias an edit removed
// while the TXT lookup ran.
func TestVerifyAliasesRefusesForeignAndRemovedAliases(t *testing.T) {
	db := lifecycleDB(t)
	for _, s := range []string{
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id, status)
		   VALUES (2, 2, 'other', '10.0.0.8', 10000, 20000, 1, 1, 'active')`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme, status, kind, domain_verified)
		   VALUES (20, 2, 1, 'taken.example', 10001, 'http', 'active', 'proxy', 1)`,
		`UPDATE routes SET aliases = 'taken.example,mine.example', verify_token = 'tok',
		   telemetry_since = '2020-01-01' WHERE id = 10`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	prev := aliasTXTContains
	t.Cleanup(func() { aliasTXTContains = prev })
	aliasTXTContains = func(context.Context, string, string) bool { return true }
	svc := &Service{DB: db, Logger: slog.Default(), PushDebounceMs: 3_600_000}
	ctx := context.Background()
	verifiedOf := func() string {
		var got string
		if err := db.QueryRow(`SELECT COALESCE(aliases_verified,'') FROM routes WHERE id = 10`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	svc.verifyAliases(ctx, 10, "taken.example,mine.example", "tok")
	if got := verifiedOf(); got != "mine.example" {
		t.Errorf("aliases_verified = %q, want mine.example (taken.example is another tenant's)", got)
	}
	var changed int
	if err := db.QueryRow(`SELECT COUNT(*) FROM telemetry_host_cutoffs
		WHERE host='mine.example' AND path_prefix='' AND segment_only=0
		  AND NOT EXISTS (SELECT 1 FROM telemetry_host_cutoffs WHERE host='serving.example')
		  AND EXISTS (SELECT 1 FROM routes WHERE id=10 AND telemetry_since='2020-01-01')`).Scan(&changed); err != nil || changed != 1 {
		t.Fatalf("expected only the verified alias to start a new interval, got %d err=%v", changed, err)
	}

	// The owner drops mine.example while a stale sweep of the old list runs.
	if _, err := db.Exec(`UPDATE routes SET aliases = 'other.example', aliases_verified = '' WHERE id = 10`); err != nil {
		t.Fatal(err)
	}
	svc.verifyAliases(ctx, 10, "taken.example,mine.example", "tok")
	if got := verifiedOf(); got != "" {
		t.Errorf("aliases_verified = %q after the alias was removed, want empty", got)
	}
}
