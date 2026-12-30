package proxygateway_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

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

func TestLegacyDomainClaimsMySQL(t *testing.T) {
	db := openIsolatedMySQL(t)
	prev := store.Driver()
	store.SetDriver("mysql")
	t.Cleanup(func() { store.SetDriver(prev) })
	checkLegacyDomainClaims(t, db)
}

func TestMigrationSSOAdoptionMySQL(t *testing.T) {
	db := openIsolatedMySQL(t)
	prev := store.Driver()
	store.SetDriver("mysql")
	t.Cleanup(func() { store.SetDriver(prev) })
	checkSSOAdoption(t, db)
}

func TestMigrationPasskeyPasswordlessMySQL(t *testing.T) {
	db := openIsolatedMySQL(t)
	prev := store.Driver()
	store.SetDriver("mysql")
	t.Cleanup(func() { store.SetDriver(prev) })
	checkPasskeyPasswordlessUpgrade(t, db)
}

func TestMigrationSignupPendingBackfillMySQL(t *testing.T) {
	db := openIsolatedMySQL(t)
	prev := store.Driver()
	store.SetDriver("mysql")
	t.Cleanup(func() { store.SetDriver(prev) })
	checkSignupPendingBackfill(t, db)
}
