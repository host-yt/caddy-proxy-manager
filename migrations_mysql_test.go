package proxygateway_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/handlers"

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

func TestMigrationOAuthIdentityBinaryKeysMySQL(t *testing.T) {
	db := openIsolatedMySQL(t)
	prev := store.Driver()
	store.SetDriver("mysql")
	t.Cleanup(func() { store.SetDriver(prev) })

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 174); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO users (id, email, password_hash, role) VALUES
		(1, 'first@example.test', 'h', 'client'), (2, 'second@example.test', 'h', 'client')`); err != nil {
		t.Fatal(err)
	}
	const issuer, subject = "https://example.test/Realm", "Account"
	if err := handlers.SaveIdentity(ctx, db, 1, "oidc", subject, "first@example.test", issuer); err != nil {
		t.Fatal(err)
	}

	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 175); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ issuer, subject string }{
		{issuer, "account"},
		{issuer, "Account "},
		{"https://example.test/realm", subject},
	} {
		var owner int64
		err := db.QueryRowContext(ctx,
			`SELECT user_id FROM oauth_identities WHERE provider = 'oidc' AND issuer = ? AND subject = ?`,
			tc.issuer, tc.subject,
		).Scan(&owner)
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("distinct identity (%q, %q): want no row, got owner %d, error %v", tc.issuer, tc.subject, owner, err)
		}
		if err := handlers.SaveIdentity(ctx, db, 2, "oidc", tc.subject, "second@example.test", tc.issuer); err != nil {
			t.Fatalf("save distinct identity (%q, %q): %v", tc.issuer, tc.subject, err)
		}
	}
	if err := handlers.SaveIdentity(ctx, db, 2, "oidc", subject, "second@example.test", issuer); !errors.Is(err, handlers.ErrIdentityOwnedByOther) {
		t.Fatalf("save existing identity for a different owner: %v", err)
	}
	var owner int64
	var email string
	if err := db.QueryRowContext(ctx,
		`SELECT user_id, email FROM oauth_identities WHERE provider = 'oidc' AND issuer = ? AND subject = ?`,
		issuer, subject,
	).Scan(&owner, &email); err != nil || owner != 1 || email != "first@example.test" {
		t.Fatalf("original binding: owner %d, email %q, error %v", owner, email, err)
	}
}
