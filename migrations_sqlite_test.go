package proxygateway_test

import (
	"context"
	"database/sql"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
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

func TestMigrationPasskeyPasswordlessSQLite(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := store.Open(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "hpg.db"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	checkPasskeyPasswordlessUpgrade(t, db)
}

func checkPasskeyPasswordlessUpgrade(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := t.Context()
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 190); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO users (id, email, password_hash, role)
		VALUES (1, 'passkey@example.test', 'legacy', 'client')`); err != nil {
		t.Fatal(err)
	}
	// Password-assisted assertions also set last_used_at before migration 191.
	if _, err := db.ExecContext(ctx, `INSERT INTO webauthn_credentials (user_id, credential_id, public_key, last_used_at)
		VALUES (1, 'key', 'public', '2025-01-02 03:04:05')`); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 191); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM webauthn_credentials
		WHERE user_id = 1 AND last_used_at = '2025-01-02 03:04:05' AND last_passwordless_at IS NULL`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("expected the legacy credential to retain last_used_at with last_passwordless_at NULL")
	}
}

func TestMigrationSignupPendingBackfillSQLite(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := store.Open(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "hpg.db"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	checkSignupPendingBackfill(t, db)
}

func checkSignupPendingBackfill(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := t.Context()
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 187); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`INSERT INTO users (id, email, password_hash, role, is_active, auth_epoch) VALUES
		 (1, 'pending@example.com', 'legacy', 'client', 0, 2),
		 (2, 'mailbox@example.com', '', 'client', 0, 1),
		 (3, 'used@example.com', '', 'client', 0, 1),
		 (4, 'active@example.com', '', 'client', 1, 0),
		 (5, 'unrelated@example.com', '', 'client', 0, 0)`,
		`INSERT INTO email_verifications (user_id, token_hash, expires_at, active_epoch, used_at) VALUES
		 (1, 'legacy', '2000-01-01', NULL, NULL),
		 (2, 'mailbox', '2000-01-01', 0, NULL),
		 (3, 'used', '2000-01-01', NULL, '1999-12-31'),
		 (4, 'active', '2000-01-01', NULL, NULL)`,
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 188); err != nil {
		t.Fatal(err)
	}
	var count, id int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(MIN(id), 0) FROM users WHERE signup_pending = 1").Scan(&count, &id); err != nil {
		t.Fatal(err)
	}
	if count != 1 || id != 1 {
		t.Fatalf("only the expired legacy signup should be pending, got count=%d first id=%d", count, id)
	}
}

// Client AI chat (184) and the admin self-plan backfill (185) both precede
// the WAF probe cursor.
func TestMigrationWAFProbeAfter185(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	db, err := store.Open(ctx, "sqlite3", filepath.Join(t.TempDir(), "hpg.db"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	const probeColumn = `SELECT COUNT(*) FROM pragma_table_info('node_push_pending') WHERE name = 'waf_probe'`
	var count int
	for _, version := range []int64{184, 185} {
		if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", version); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(ctx, probeColumn).Scan(&count); err != nil || count != 0 {
			t.Fatalf("waf_probe must be added after version %d: count=%d, err=%v", version, count, err)
		}
	}
	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, probeColumn).Scan(&count); err != nil || count != 1 {
		t.Fatalf("missing waf_probe after upgrade: count=%d, err=%v", count, err)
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

	t.Setenv("HPG_TELEMETRY_DRAINED", "1")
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

func TestSQLiteServiceIDsAfterAuditPruning(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	ctx := t.Context()
	db, err := store.Open(ctx, "sqlite3", filepath.Join(t.TempDir(), "services.db"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 188); err != nil {
		t.Fatal(err)
	}
	const create = `INSERT INTO services (client_id,name,backend_ip,allowed_port_start,allowed_port_end,plan_id,node_group_id)
		VALUES (1,'billing','192.0.2.1',1,80,1,1)`
	for _, q := range []string{
		`INSERT INTO node_groups (id,name) VALUES (1,'default')`,
		`INSERT INTO plans (id,name,node_group_id) VALUES (1,'basic',1)`,
		`INSERT INTO users (id,email,password_hash,role) VALUES (1,'a@x','h','client')`,
		`INSERT INTO clients (id,user_id,display_name) VALUES (1,1,'first')`,
		create,
		`INSERT INTO audit_log (actor_type,action,entity,entity_id,created_at)
		 SELECT 'api','fossbilling.service.delete','service',id,'2000-01-01' FROM services`,
		"DELETE FROM services",
		"INSERT OR REPLACE INTO settings (`key`,value) VALUES ('audit.retention_days','1')",
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := audit.Prune(ctx, db); err != nil || n != 1 {
		t.Fatalf("pruned %d records, err=%v", n, err)
	}
	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatal(err)
	}
	var last int64 = 1<<48 - 1
	for range 2 {
		res, err := db.ExecContext(ctx, create)
		if err != nil {
			t.Fatal(err)
		}
		id, err := res.LastInsertId()
		if err != nil || id <= last {
			t.Fatalf("new service id=%d after %d, err=%v", id, last, err)
		}
		last = id
		if _, err := db.ExecContext(ctx, "DELETE FROM services"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNodeHistoryDrainAfterLastRouteDeleted(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	t.Setenv("HPG_TELEMETRY_DRAINED", "0")
	ctx := t.Context()
	db, err := store.Open(ctx, "sqlite3", filepath.Join(t.TempDir(), "history.db"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 188); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO node_groups (id,name) VALUES (1,'default')`,
		`INSERT INTO caddy_nodes (id,name,api_url,node_group_id,agent_token_hash)
		 VALUES (1,'edge','http://127.0.0.1:1',1,SHA2('agent',256))`,
		`INSERT INTO plans (id,name,node_group_id) VALUES (1,'basic',1)`,
		`INSERT INTO users (id,email,password_hash,role) VALUES (1,'a@x','h','client')`,
		`INSERT INTO clients (id,user_id,display_name) VALUES (1,1,'first')`,
		`INSERT INTO services (id,client_id,name,backend_ip,allowed_port_start,allowed_port_end,plan_id,node_group_id)
		 VALUES (1,1,'svc','192.0.2.1',1,80,1,1)`,
		`INSERT INTO routes (service_id,caddy_node_id,domain,upstream_port,domain_verified,status)
		 VALUES (1,1,'deleted.example',80,1,'active')`,
		`DELETE FROM routes`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err == nil || !strings.Contains(err.Error(), "00189") {
		t.Fatalf("upgrade with a registered agent but no remaining routes: %v", err)
	}
	t.Setenv("HPG_TELEMETRY_DRAINED", "1")
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 191); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HPG_TELEMETRY_DRAINED", "0")
	if _, err := db.ExecContext(ctx, "DELETE FROM caddy_nodes"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO telemetry_host_cutoffs (host,path_prefix,segment_only,released_at)
		VALUES ('deleted.example','',0,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 193); err == nil || !strings.Contains(err.Error(), "00193") {
		t.Fatalf("upgrade with only historical matchers: %v", err)
	}
}

func TestLegacyDomainClaimsSQLite(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := store.Open(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "claims.db"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	before := time.Now().UTC().Truncate(time.Second)
	checkLegacyDomainClaims(t, db)
	var cutoff time.Time
	if err := db.QueryRow("SELECT telemetry_since FROM routes r JOIN services s ON s.id=r.service_id WHERE r.id=4").Scan(&cutoff); err != nil || cutoff.Before(before) {
		t.Fatalf("pre-upgrade route cutoff=%v err=%v", cutoff, err)
	}
	res, err := db.Exec(`INSERT INTO services (client_id,name,backend_ip,allowed_port_start,allowed_port_end,plan_id,node_group_id)
		VALUES (1,'billing','192.0.2.1',1,80,1,1)`)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := res.LastInsertId(); err != nil || id <= 9 {
		t.Fatalf("new service id=%d err=%v", id, err)
	}
}

func checkLegacyDomainClaims(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := t.Context()
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 120); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO node_groups (id, name) VALUES (1, 'default')`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, is_enabled) VALUES (1, 'edge', 'http://127.0.0.1:1', 1, 1)`,
		`INSERT INTO plans (id, name, node_group_id) VALUES (1, 'basic', 1)`,
		`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'a@x', 'h', 'client'), (2, 'b@x', 'h', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (1, 1, 'first'), (2, 2, 'second')`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		 VALUES (1, 1, 'one', '10.0.0.5', 1, 65535, 1, 1), (2, 2, 'two', '10.0.0.6', 1, 65535, 1, 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, status, ssl_issued_at)
		 VALUES (1, 1, 1, 'live.example', 8001, 'active', NULL),
		        (2, 1, 1, 'pending.example', 8002, 'pending_dns', NULL),
		        (3, 1, 1, 'another.example', 8003, 'pending_dns', NULL),
		        (4, 1, 1, 'issued.example', 8004, 'pending_dns', CURRENT_TIMESTAMP),
		        (5, 1, 1, 'disabled.example', 8005, 'disabled', NULL),
		        (6, 1, 1, 'failed.example', 8006, 'failed', NULL),
		        (7, 1, 1, 'compiled.example', 8007, 'pending_dns', NULL),
		        (9, 1, 1, 'http.example', 8009, 'pending_dns', NULL),
		        (10, 2, 1, 'suspended.example', 8010, 'disabled', NULL),
		        (11, 2, 1, 'suspended-http.example', 8011, 'disabled', NULL),
		        (12, 1, 1, 'incremental.example', 8012, 'active', NULL),
		        (13, 2, 1, 'suspended-incremental.example', 8013, 'active', NULL),
		        (14, 1, 1, 'pushed-tls.example', 8014, 'pending_dns', NULL),
		        (15, 1, 1, 'http-to-tls.example', 8015, 'active', NULL),
		        (16, 2, 1, 'suspended-http-to-tls.example', 8016, 'active', NULL)`,
		`UPDATE routes SET ssl_enabled=0, last_pushed_at=CURRENT_TIMESTAMP WHERE id IN (9,11)`,
		`UPDATE routes SET last_pushed_at=CURRENT_TIMESTAMP WHERE id=14`,
		// v1.2.1 activated HTTP routes after incremental pushes without
		// stamping last_pushed_at. The API could then enable TLS without
		// another push before DNS failure or suspension hid the active status.
		`UPDATE routes SET ssl_enabled=0, force_https=0, dns_checked_at=CURRENT_TIMESTAMP WHERE id IN (12,13,15,16)`,
		`UPDATE routes SET ssl_enabled=1, force_https=1 WHERE id IN (15,16)`,
		`UPDATE routes SET status='pending_dns', last_error='DNS mismatch', dns_checked_at=CURRENT_TIMESTAMP WHERE id IN (12,15)`,
		`UPDATE routes SET status='disabled' WHERE id IN (13,16)`,
		`UPDATE services SET status='suspended' WHERE id=2`,
		`INSERT INTO audit_log (actor_type, action, entity, entity_id) VALUES ('api','fossbilling.service.delete','service','9')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 181); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE routes SET last_compile_status='ok' WHERE id=7"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO routes
		(id, service_id, caddy_node_id, domain, upstream_port, status, domain_verified, created_at)
		VALUES (8, 1, 1, 'platform.example', 8008, 'pending_dns', 1, '2037-01-01 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HPG_TELEMETRY_DRAINED", "0")
	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err == nil || !strings.Contains(err.Error(), "HPG_TELEMETRY_DRAINED") {
		t.Fatalf("upgrade without drain confirmation: %v", err)
	}
	// A prior drain for 189 cannot cover records queued before 193.
	t.Setenv("HPG_TELEMETRY_DRAINED", "1")
	for _, version := range []int64{189, 190, 191, 192} {
		if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", version); err != nil {
			t.Fatalf("upgrade to %d: %v", version, err)
		}
		t.Setenv("HPG_TELEMETRY_DRAINED", "0")
		err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations")
		if err == nil || !strings.Contains(err.Error(), "00193") || !strings.Contains(err.Error(), "HPG_TELEMETRY_DRAINED") {
			t.Fatalf("upgrade from %d without node history drain: %v", version, err)
		}
	}
	t.Setenv("HPG_TELEMETRY_DRAINED", "1")
	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HPG_TELEMETRY_DRAINED", "0")
	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatalf("restart after migration: %v", err)
	}
	var reset, suspended, tokens, preserved, modern int
	if err := db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM routes r JOIN route_domain_legacy_claims l ON l.route_id=r.id
		 WHERE r.id IN (2,3) AND l.proof_reset=1 AND r.domain_verified=0 AND r.status='pending_dns'
		   AND LENGTH(r.verify_token)=32 AND r.claim_scope=r.service_id),
		(SELECT COUNT(*) FROM routes r JOIN route_domain_legacy_claims l ON l.route_id=r.id
		 WHERE r.id=10 AND l.proof_reset=1 AND r.domain_verified=0 AND r.status='disabled'
		   AND r.disabled_reason='service_suspended' AND LENGTH(r.verify_token)=32 AND r.claim_scope=r.service_id),
		(SELECT COUNT(DISTINCT verify_token) FROM routes WHERE id IN (2,3,10)),
		(SELECT COUNT(*) FROM routes r JOIN route_domain_legacy_claims l ON l.route_id=r.id
		 WHERE r.id IN (1,4,5,6,7,9,11,14) AND l.proof_reset=0 AND r.domain_verified=1
		   AND r.verify_token='' AND r.status=l.prior_status),
		(SELECT COUNT(*) FROM routes WHERE id=8 AND domain_verified=1 AND verify_token='')`).Scan(&reset, &suspended, &tokens, &preserved, &modern); err != nil {
		t.Fatal(err)
	}
	if reset != 2 || suspended != 1 || tokens != 3 || preserved != 8 || modern != 1 {
		t.Fatalf("reset=%d suspended=%d unique tokens=%d preserved=%d modern=%d", reset, suspended, tokens, preserved, modern)
	}
	var incremental int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM routes r JOIN route_domain_legacy_claims l ON l.route_id=r.id
		WHERE l.proof_reset=0 AND r.domain_verified=1 AND r.verify_token='' AND r.claim_scope=0
		  AND ((r.id IN (12,13) AND r.ssl_enabled=0) OR (r.id IN (15,16) AND r.ssl_enabled=1))
		  AND r.dns_checked_at IS NOT NULL AND r.ssl_issued_at IS NULL AND r.last_pushed_at IS NULL AND r.last_compile_status=''
		  AND r.status=l.prior_status AND ((r.id IN (12,15) AND r.status='pending_dns' AND r.last_error='DNS mismatch')
		    OR (r.id IN (13,16) AND r.status='disabled' AND r.disabled_reason='service_suspended'))`).Scan(&incremental); err != nil || incremental != 4 {
		t.Fatalf("incrementally pushed HTTP routes retained for review=%d, err=%v", incremental, err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE routes SET telemetry_since='2020-01-01' WHERE id IN (10,11,13,16)"); err != nil {
		t.Fatal(err)
	}
	svc := routes.Service{DB: db, Logger: slog.Default(), PushDebounceMs: 3_600_000}
	if err := svc.ResumeService(ctx, 2); err != nil {
		t.Fatal(err)
	}
	var resumed int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM routes WHERE disabled_reason IS NULL
		AND ((id=10 AND domain_verified=0 AND status='pending_dns' AND LENGTH(verify_token)=32 AND telemetry_since='2020-01-01')
		  OR (id IN (11,13,16) AND domain_verified=1 AND status='active' AND telemetry_since>'2020-01-01'))`).Scan(&resumed); err != nil || resumed != 4 {
		t.Fatalf("resume preserved verification decisions on %d routes, err=%v", resumed, err)
	}
	if _, err := svc.Create(ctx, 2, routes.CreateInput{
		ServiceID: 2, Domain: "pending.example", UpstreamPort: 9000, Disabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	var claims int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM routes WHERE domain='pending.example' AND domain_verified=0").Scan(&claims); err != nil || claims != 2 {
		t.Fatalf("pending claims=%d err=%v", claims, err)
	}
	// Exercise both dialects with the same verified legacy route. A later
	// deletion must preserve the prior alias release after a rename.
	for _, q := range []string{
		"INSERT INTO caddy_nodes (id,name,api_url,node_group_id) VALUES (2,'peer','http://127.0.0.1:2',1)",
		"INSERT INTO route_node_assignments (route_id,node_id) VALUES (4,2)",
		"DELETE FROM route_node_assignments WHERE route_id=4 AND node_id=2",
		"UPDATE routes SET aliases_verified='A.example; b.example' WHERE id=1",
		"UPDATE routes SET aliases_verified=NULL, domain='renamed.example' WHERE id=1",
		"UPDATE routes SET caddy_node_id=2 WHERE id=1",
		"UPDATE routes SET domain='last.example' WHERE id=1",
		"INSERT INTO route_node_assignments (route_id,node_id) VALUES (1,1)",
		"DELETE FROM routes WHERE id=1",
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	var released int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telemetry_host_cutoffs
		WHERE host IN ('issued.example','live.example','a.example','b.example','renamed.example') AND released_at IS NOT NULL`).Scan(&released); err != nil || released != 5 {
		t.Fatalf("released hostnames=%d err=%v", released, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telemetry_node_releases
		WHERE (node_id=1 AND host IN ('live.example','a.example','b.example','renamed.example','last.example'))
		   OR (node_id=2 AND host IN ('issued.example','renamed.example','last.example'))`).Scan(&released); err != nil || released != 8 {
		t.Fatalf("released node matchers=%d err=%v", released, err)
	}
}
