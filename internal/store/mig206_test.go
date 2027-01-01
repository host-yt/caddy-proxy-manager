package store

import (
	"database/sql"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
)

// MariaDB commits every DDL statement, so 00206 can stop between any two of
// them and must finish from there without losing certificate rows.
func TestMig206RouteCertsPerNode(t *testing.T) {
	// Each list turns a finished migration into a stop at an earlier step.
	stops := map[string][]string{
		"not recorded":   nil,
		"old table left": {"CREATE TABLE route_certs_previous (id INT)"},
		"renamed away": {
			"ALTER TABLE route_certs RENAME TO route_certs_per_node",
			"CREATE TABLE route_certs_previous (id INT)",
		},
	}
	for _, driver := range []string{"sqlite3", "mysql"} {
		t.Run(driver, func(t *testing.T) {
			prev := Driver()
			SetDriver(driver)
			t.Cleanup(func() { SetDriver(prev) })
			ctx := t.Context()

			var db *sql.DB
			var migFS fs.FS = os.DirFS("../../migrations")
			dialect := goose.DialectMySQL
			if driver == "mysql" {
				db = openIsolatedMySQLTestDB126(t)
			} else {
				var err error
				if db, err = Open(ctx, driver, filepath.Join(t.TempDir(), "hpg.db"), 10*time.Second); err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				migFS, dialect = &sqliteFS{base: migFS}, goose.DialectSQLite3
			}
			p, err := goose.NewProvider(dialect, db, migFS, goose.WithAllowOutofOrder(true))
			if err != nil {
				t.Fatal(err)
			}
			exec := func(queries ...string) {
				t.Helper()
				for _, q := range queries {
					if _, err := db.ExecContext(ctx, q); err != nil {
						t.Fatalf("%s: %v", q, err)
					}
				}
			}
			check := func(step string) {
				t.Helper()
				var status string
				if err := db.QueryRowContext(ctx, "SELECT status FROM route_certs WHERE route_id = 1 AND node_id = 1").Scan(&status); err != nil || status != "issued" {
					t.Fatalf("%s: status %q, %v", step, status, err)
				}
				for _, table := range []string{"route_certs_per_node", "route_certs_primary", "route_certs_previous"} {
					if _, err := db.ExecContext(ctx, "SELECT 1 FROM "+table); err == nil {
						t.Fatalf("%s: %s still exists", step, table)
					}
				}
			}
			up := func(step string) {
				t.Helper()
				if _, err := p.UpTo(ctx, 206); err != nil {
					t.Fatalf("%s: %v", step, err)
				}
				check(step)
				// Two nodes per route prove the new key.
				exec("INSERT INTO route_certs (route_id, domain, node_id) VALUES (1, 'a.example.test', 2)",
					"DELETE FROM route_certs WHERE node_id = 2")
			}

			if _, err := p.UpTo(ctx, 205); err != nil {
				t.Fatal(err)
			}
			exec(
				`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'single')`,
				`INSERT INTO caddy_nodes (id, name, api_url, node_group_id) VALUES (1, 'edge1', 'http://10.0.0.2:2019', 1)`,
				`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'c@example.test', 'h', 'client')`,
				`INSERT INTO plans (id, name, node_group_id) VALUES (1, 'basic', 1)`,
				`INSERT INTO clients (id, user_id) VALUES (1, 1)`,
				`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
					VALUES (1, 1, 'svc', '10.0.0.5', 1, 65535, 1, 1)`,
				`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port) VALUES (1, 1, 1, 'a.example.test', 8080)`,
				`INSERT INTO route_certs (route_id, domain, node_id, status) VALUES (1, 'a.example.test', 1, 'issued')`,
			)
			if driver == "mysql" {
				exec("CREATE TABLE route_certs_per_node (id INT)") // stopped before the copy
			}
			up("first run")
			if driver == "mysql" {
				for step, queries := range stops {
					exec(queries...)
					exec("DELETE FROM goose_db_version WHERE version_id = 206")
					up(step)
				}
			}
			if _, err := p.DownTo(ctx, 205); err != nil {
				t.Fatal(err)
			}
			check("down")
			up("up again")
		})
	}
}

func TestMigrationLockTimeout(t *testing.T) {
	db := openIsolatedMySQLTestDB126(t)
	ctx := t.Context()
	first, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := lockMigrations(ctx, first, 60); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = first.ExecContext(ctx, "DO RELEASE_LOCK('hpg_goose_migrate')") }()
	if err := lockMigrations(ctx, second, 1); err != ErrMigrationLocked { //nolint:errorlint // returned as is
		t.Fatalf("second instance: %v", err)
	}
}
