package proxygateway_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// TestMigrationsApplyOnSQLite runs the whole migration set through the real
// runner on a real SQLite file - the same path the install wizard takes when
// db_driver=sqlite. Unit-testing single transform rules missed migration
// 00018 shipping a bare NOW(), which aborted every SQLite install with
// "no such function: NOW".
func TestMigrationsApplyOnSQLite(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second) // hosted runners are slow
	defer cancel()

	dsn := filepath.Join(t.TempDir(), "hpg.db")
	db, err := store.Open(ctx, "sqlite3", dsn, 10*time.Second)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatalf("migrations failed on sqlite: %v", err)
	}

	// Spot-check that real schema landed, not just an empty goose ledger.
	for _, table := range []string{"routes", "users", "caddy_nodes", "node_groups", "settings"} {
		var name string
		if err := db.QueryRowContext(ctx,
			"SELECT name FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&name); err != nil {
			t.Fatalf("table %q missing after migrate: %v", table, err)
		}
	}
}

// TestMigrationsUpgradeFromPreviousRelease exercises the path a real upgrade
// takes and a from-empty apply never does: an existing schema at the previous
// migration, then the newest one applied on top of live data.
//
// A migration that only works against a freshly created table - a column added
// with a NOT NULL and no default, an index over data that already violates it -
// passes the from-empty test and fails on the first real deployment.
func TestMigrationsUpgradeFromPreviousRelease(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	latest, err := store.LatestMigrationVersion(proxygateway.MigrationsFS, "migrations")
	if err != nil {
		t.Fatalf("latest migration version: %v", err)
	}

	dsn := filepath.Join(t.TempDir(), "hpg.db")
	db, err := store.Open(ctx, "sqlite3", dsn, 10*time.Second)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	// Stand up the schema as of the previous release.
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", latest-1); err != nil {
		t.Fatalf("migrate to N-1 (%d): %v", latest-1, err)
	}

	// Put a row in the table upgrades most often touch, so the newest
	// migration runs against data rather than an empty table.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'single')`); err != nil {
		t.Fatalf("seed node_groups: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id) VALUES (1, 'edge1', 'http://10.0.0.2:2019', 1)`); err != nil {
		t.Fatalf("seed caddy_nodes: %v", err)
	}

	// Now the upgrade itself.
	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatalf("upgrade N-1 -> N failed: %v", err)
	}

	var applied int64
	if err := db.QueryRowContext(ctx,
		"SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1").Scan(&applied); err != nil {
		t.Fatalf("read goose version: %v", err)
	}
	if applied != latest {
		t.Fatalf("applied version = %d, want %d", applied, latest)
	}
	// The seeded row must have survived the upgrade.
	var name string
	if err := db.QueryRowContext(ctx, "SELECT name FROM caddy_nodes WHERE id = 1").Scan(&name); err != nil {
		t.Fatalf("seeded node lost in upgrade: %v", err)
	}
	if name != "edge1" {
		t.Fatalf("node name = %q after upgrade, want edge1", name)
	}
}

// The 1.6.0 backfill moves every SSO-protected route to strict mode. It runs
// against live rows, so it is exercised the way an upgrade meets them: schema
// at the migration before it, real routes, then the migration on top.
func TestMigrationSSOStrictBackfill(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	dsn := filepath.Join(t.TempDir(), "hpg.db")
	db, err := store.Open(ctx, "sqlite3", dsn, 10*time.Second)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	const backfill = 147
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", backfill-1); err != nil {
		t.Fatalf("migrate to %d: %v", backfill-1, err)
	}
	seed := []string{
		`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'single')`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id) VALUES (1, 'edge1', 'http://10.0.0.2:2019', 1)`,
		`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'c@x', 'h', 'client')`,
		`INSERT INTO plans (id, name, node_group_id) VALUES (1, 'basic', 1)`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (1, 1, 'tenant')`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		 VALUES (1, 1, 'svc', '10.0.0.5', 1, 65535, 1, 1)`,
		// SSO-protected but gating page loads only: the row the backfill exists for.
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, sso_provider_url, sso_strict_mode)
		 VALUES (1, 1, 1, 'app.example.com', 8080, 'https://sso.example.com', 0)`,
		// Already strict, and one with no SSO at all: neither may move.
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, sso_provider_url, sso_strict_mode)
		 VALUES (2, 1, 1, 'api.example.com', 8080, 'https://sso.example.com', 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, sso_provider_url, sso_strict_mode)
		 VALUES (3, 1, 1, 'plain.example.com', 8080, '', 0)`,
	}
	for _, q := range seed {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}

	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}

	want := map[int64]int{1: 1, 2: 1, 3: 0}
	for id, strict := range want {
		var got int
		if err := db.QueryRowContext(ctx, "SELECT sso_strict_mode FROM routes WHERE id = ?", id).Scan(&got); err != nil {
			t.Fatalf("read route %d: %v", id, err)
		}
		if got != strict {
			t.Errorf("route %d sso_strict_mode = %d, want %d", id, got, strict)
		}
	}
}

// 00165 gives legacy unscoped API keys an explicit scope set, because empty
// scopes stop meaning full access (#53). Scoped keys must not move.
func TestMigrationAPIKeyExplicitScopes(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	db, err := store.Open(ctx, "sqlite3", filepath.Join(t.TempDir(), "hpg.db"), 10*time.Second)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	const backfill = 165
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", backfill-1); err != nil {
		t.Fatalf("migrate to %d: %v", backfill-1, err)
	}
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'a@x', 'h', 'admin'), (2, 'c@x', 'h', 'client')`,
		`INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash, scopes) VALUES
		   (1, 1, 'legacy-admin', 'aaaaaaaa', 'h', ''),
		   (2, 2, 'legacy-client', 'bbbbbbbb', 'h', ' '),
		   (3, 1, 'scoped', 'cccccccc', 'h', 'routes')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}

	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}

	want := map[int64]string{
		1: "services,routes,nodes,admin:read,admin:write",
		2: "client:read,client:write",
		3: "routes",
	}
	for id, scopes := range want {
		var got string
		if err := db.QueryRowContext(ctx, "SELECT scopes FROM api_keys WHERE id = ?", id).Scan(&got); err != nil {
			t.Fatalf("read key %d: %v", id, err)
		}
		if got != scopes {
			t.Errorf("key %d scopes = %q, want %q", id, got, scopes)
		}
	}
}

// 00173 marks nodes that are enabled today as approved, since only approved
// nodes now receive pushes. Disabled unapproved nodes (pending a join
// approval) and already-approved nodes must not move.
func TestMigrationsNodeApprovedBackfillSQLite(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	db, err := store.Open(ctx, "sqlite3", filepath.Join(t.TempDir(), "hpg.db"), 10*time.Second)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()
	checkNodeApprovedBackfill(ctx, t, db)
}

// checkNodeApprovedBackfill runs the 00173 upgrade on db (either driver) and
// asserts which rows it touched.
func checkNodeApprovedBackfill(ctx context.Context, t *testing.T, db *sql.DB) {
	t.Helper()
	const backfill = 173
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", backfill-1); err != nil {
		t.Fatalf("migrate to %d: %v", backfill-1, err)
	}
	for _, q := range []string{
		`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'single')`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, is_enabled, approved_at, created_at) VALUES
		   (1, 'legacy', 'http://10.0.0.2:2019', 1, 1, NULL, '2019-05-06 07:08:09'),
		   (2, 'pending', 'http://10.0.0.3:2019', 1, 0, NULL, '2019-05-06 07:08:09'),
		   (3, 'approved', 'http://10.0.0.4:2019', 1, 1, '2020-01-02 03:04:05', '2019-05-06 07:08:09')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	for _, c := range []struct {
		id   int64
		cond string
	}{
		{1, "approved_at = created_at"},
		{2, "approved_at IS NULL"},
		{3, "approved_at = '2020-01-02 03:04:05'"},
	} {
		var ok bool
		if err := db.QueryRowContext(ctx,
			"SELECT "+c.cond+" FROM caddy_nodes WHERE id = ?", c.id).Scan(&ok); err != nil {
			t.Fatalf("read node %d: %v", c.id, err)
		}
		if !ok {
			t.Errorf("node %d: want %s after backfill", c.id, c.cond)
		}
	}
}

func TestMigrationRetiredIDsSQLite(t *testing.T) {
	prev := store.Driver()
	t.Cleanup(func() { store.SetDriver(prev) })
	ctx := context.Background()
	db, err := store.Open(ctx, "sqlite3", filepath.Join(t.TempDir(), "upgrade.db"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 178); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"INSERT INTO node_groups (id, name) VALUES (1, 'g')",
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, current_routes)
		 VALUES (1, 'a', 'http://a', 1, 8), (2, 'b', 'http://b', 1, 0), (3, 'c', 'http://c', 1, 9)`,
		"INSERT INTO users (id, email, password_hash, role) VALUES (1, 'a@b.c', 'x', 'client')",
		"INSERT INTO clients (id, user_id) VALUES (1, 1)",
		"INSERT INTO plans (id, name, node_group_id) VALUES (1, 'p', 1)",
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		 VALUES (1, 1, 'svc', '10.9.9.9', 1, 65535, 1, 1)`,
		`INSERT INTO mtls_cas (id, name, common_name, cert_pem, key_pem_enc, not_before, not_after, status)
		 VALUES (1, 'ca', 'ca', 'pem', 'key', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'active')`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, require_client_cert, mtls_ca_id)
		 VALUES (1, 1, 1, 'one.example', 80, 1, 1), (2, 1, 1, 'two.example', 81, 1, 8)`,
		"INSERT INTO route_node_assignments (route_id, node_id) VALUES (1, 1), (1, 2)",
		"INSERT INTO route_basic_auth_users (route_id, username, bcrypt_hash) VALUES (1, 'keep', 'a'), (8, 'old', 'b')",
		"INSERT INTO route_alias_legacy_claims (route_id, aliases) VALUES (1, 'keep.example'), (8, 'old.example')",
		`INSERT INTO email_verifications (user_id, token_hash, expires_at)
		 VALUES (1, 'keep', CURRENT_TIMESTAMP), (8, 'old', CURRENT_TIMESTAMP)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 179); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"SELECT COUNT(*) FROM caddy_nodes WHERE id = 1 AND current_routes = 2",
		"SELECT COUNT(*) FROM caddy_nodes WHERE id = 2 AND current_routes = 1",
		"SELECT COUNT(*) FROM caddy_nodes WHERE id = 3 AND current_routes = 0",
		"SELECT COUNT(*) FROM routes WHERE id = 1 AND require_client_cert = 1 AND mtls_ca_id = 1",
		"SELECT COUNT(*) FROM routes WHERE id = 2 AND require_client_cert = 1 AND mtls_ca_id IS NULL",
		"SELECT COUNT(*) FROM route_basic_auth_users",
		"SELECT COUNT(*) FROM route_basic_auth_users WHERE route_id = 1",
		"SELECT COUNT(*) FROM route_alias_legacy_claims",
		"SELECT COUNT(*) FROM route_alias_legacy_claims WHERE route_id = 1",
		"SELECT COUNT(*) FROM email_verifications",
		"SELECT COUNT(*) FROM email_verifications WHERE user_id = 1",
	} {
		var n int
		if err := db.QueryRow(q).Scan(&n); err != nil || n != 1 {
			t.Errorf("%s = %d, want 1, err = %v", q, n, err)
		}
	}
}
