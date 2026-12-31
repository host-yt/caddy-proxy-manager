package backup_test

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/backup"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// A real restore: full schema, dump, replay into an empty database, then
// compare every stored value of every table. Time columns are the point: the
// drivers hand them back as time.Time, which must not be written as Go prints it.

const typesDDL = `CREATE TABLE zz_types (id INTEGER PRIMARY KEY, ts TIMESTAMP NULL,
	dt DATETIME(6) NULL, d DATE NULL, bin VARBINARY(16) NULL, body TEXT NULL)`

var typesRows = []string{
	`INSERT INTO zz_types VALUES (1, '2026-03-04 05:06:07', '2026-03-04 05:06:07.123456', '2026-03-04', X'00FF27', 'a;b''c')`,
	`INSERT INTO zz_types VALUES (2, NULL, NULL, NULL, NULL, NULL)`,
}

func TestFullRestoreSQLite(t *testing.T) {
	ctx := testDriver(t, "sqlite3")
	open := func(name string) *sql.DB {
		db, err := store.Open(ctx, "sqlite3", filepath.Join(t.TempDir(), name), 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	src, dst := open("src.db"), open("dst.db")
	dump := seedAndDump(t, ctx, src)
	for _, stmt := range backup.SplitSQLStatements(dump) {
		if _, err := dst.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("restore: %v\n%s", err, stmt)
		}
	}
	compareAll(t, ctx, src, dst,
		"SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
		"SELECT name FROM pragma_table_info(?)",
		func(c string) string { return "quote(`" + c + "`)" })
}

func TestFullRestoreMySQL(t *testing.T) {
	dsn := os.Getenv("TEST_DB_DSN")
	if dsn == "" {
		t.Skip("TEST_DB_DSN not set")
	}
	ctx := testDriver(t, "mysql")
	open := func(suffix string) *sql.DB {
		cfg, err := mysql.ParseDSN(dsn)
		if err != nil {
			t.Fatal(err)
		}
		base, err := sql.Open("mysql", dsn)
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("hpg_restore_%s_%d", suffix, time.Now().UnixNano())
		if _, err := base.Exec("CREATE DATABASE " + name); err != nil {
			t.Fatal(err)
		}
		// Same session settings as the panel's DSN.
		cfg.DBName, cfg.ParseTime, cfg.Loc, cfg.MultiStatements = name, true, time.UTC, true
		cfg.Params = map[string]string{"charset": "utf8mb4", "time_zone": "'+00:00'"}
		db, err := sql.Open("mysql", cfg.FormatDSN())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = db.Close()
			_, _ = base.Exec("DROP DATABASE " + name)
			_ = base.Close()
		})
		return db
	}
	src, dst := open("src"), open("dst")
	dump := seedAndDump(t, ctx, src)
	// Replay from a session in another zone, as a plain `mariadb < dump.sql` may.
	conn, err := dst.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SET time_zone = '+05:00'"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, dump); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if _, err := conn.ExecContext(ctx, "SET time_zone = '+00:00'"); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	compareAll(t, ctx, src, dst,
		"SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type='BASE TABLE' ORDER BY table_name",
		"SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? ORDER BY ordinal_position",
		func(c string) string { return "HEX(CAST(`" + c + "` AS BINARY))" })
}

func testDriver(t *testing.T, name string) context.Context {
	prev := store.Driver()
	store.SetDriver(name)
	t.Cleanup(func() { store.SetDriver(prev) })
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func seedAndDump(t *testing.T, ctx context.Context, db *sql.DB) string {
	t.Helper()
	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for _, q := range append([]string{typesDDL}, typesRows...) {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	var dump bytes.Buffer
	if err := backup.DumpDatabase(ctx, db, &dump); err != nil {
		t.Fatalf("dump: %v", err)
	}
	return dump.String()
}

func stringsOf(t *testing.T, ctx context.Context, db *sql.DB, q string, args ...any) []string {
	t.Helper()
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	var out []string
	for rows.Next() {
		vals := make([]sql.NullString, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		parts := make([]string, len(cols))
		for i, v := range vals {
			parts[i] = fmt.Sprintf("%s=%q/%t", cols[i], v.String, v.Valid)
		}
		out = append(out, strings.Join(parts, " "))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func names(t *testing.T, ctx context.Context, db *sql.DB, q string, args ...any) []string {
	t.Helper()
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func compareAll(t *testing.T, ctx context.Context, src, dst *sql.DB, tablesQ, colsQ string, expr func(string) string) {
	t.Helper()
	tables := names(t, ctx, src, tablesQ)
	if got := names(t, ctx, dst, tablesQ); !slices.Equal(tables, got) {
		t.Fatalf("tables differ: %v vs %v", tables, got)
	}
	bad := 0
	for _, table := range tables {
		cols := names(t, ctx, src, colsQ, table)
		sel := make([]string, len(cols))
		for i, c := range cols {
			sel[i] = expr(c) + " AS `" + c + "`"
		}
		q := "SELECT " + strings.Join(sel, ", ") + " FROM `" + table + "`"
		want, got := stringsOf(t, ctx, src, q), stringsOf(t, ctx, dst, q)
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(want, got) && bad < 5 {
			bad++
			i := 0
			for i < len(want) && i < len(got) && want[i] == got[i] {
				i++
			}
			t.Errorf("%s differs (%d vs %d rows), first:\n want %v\n got  %v", table, len(want), len(got), at(want, i), at(got, i))
		}
	}
	// A restored database must still boot: migrations are a no-op, triggers return.
	if err := store.RunMigrations(ctx, dst, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatalf("boot after restore: %v", err)
	}
}

func at(s []string, i int) string {
	if i < len(s) {
		return s[i]
	}
	return "<none>"
}
