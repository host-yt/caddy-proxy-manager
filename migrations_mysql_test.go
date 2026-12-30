package proxygateway_test

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/pressly/goose/v3"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// openIsolatedMySQL creates a throw-away database on the TEST_DB_DSN server,
// dropped on cleanup, so a partial migrate never touches the shared fixture DB.
func openIsolatedMySQL(t *testing.T) *sql.DB {
	t.Helper()
	required := os.Getenv("TEST_DB_REQUIRE_MYSQL") != ""
	skip := func(format string, args ...any) {
		t.Helper()
		if required {
			t.Fatalf("TEST_DB_REQUIRE_MYSQL=1: "+format, args...)
		}
		t.Skipf(format, args...)
	}
	dsn := os.Getenv("TEST_DB_DSN")
	if dsn == "" {
		skip("TEST_DB_DSN not set")
	}
	base, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	if err := base.Ping(); err != nil {
		base.Close()
		skip("DB not reachable: %v", err)
	}
	name := fmt.Sprintf("hpg_mig_test_%d", time.Now().UnixNano())
	if _, err := base.Exec("CREATE DATABASE " + name); err != nil {
		base.Close()
		skip("cannot create isolated test database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = base.Exec("DROP DATABASE IF EXISTS " + name)
		base.Close()
	})
	testDSN := regexp.MustCompile(`/[^/?]+(\?|$)`).ReplaceAllString(dsn, "/"+name+"$1")
	db, err := sql.Open("mysql", testDSN)
	if err != nil {
		t.Fatalf("sql.Open isolated db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestMigrationsNodeApprovedBackfillMySQL(t *testing.T) {
	db := openIsolatedMySQL(t)
	prev := store.Driver()
	store.SetDriver("mysql")
	t.Cleanup(func() { store.SetDriver(prev) })

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	checkNodeApprovedBackfill(ctx, t, db)
}

func TestMigrationRetiredIDsPartialDownMySQL(t *testing.T) {
	db := openIsolatedMySQL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	migrations, err := fs.Sub(proxygateway.MigrationsFS, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	p, err := goose.NewProvider(goose.DialectMySQL, db, migrations, goose.WithAllowOutofOrder(true))
	if err != nil {
		t.Fatal(err)
	}
	// MySQL commits DDL independently. Retry Down with either column already gone.
	for _, partial := range []string{"ALTER TABLE routes DROP COLUMN route_binding", "ALTER TABLE users DROP COLUMN session_binding"} {
		if _, err := p.UpTo(ctx, 179); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, partial); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Down(ctx); err != nil {
			t.Fatalf("down after %s: %v", partial, err)
		}
		var left int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()
			AND ((TABLE_NAME = 'routes' AND COLUMN_NAME = 'route_binding') OR
			     (TABLE_NAME = 'users' AND COLUMN_NAME = 'session_binding'))`).Scan(&left); err != nil || left != 0 {
			t.Fatalf("remaining binding columns = %d, err = %v", left, err)
		}
	}
}
