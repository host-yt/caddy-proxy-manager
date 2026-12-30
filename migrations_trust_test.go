package proxygateway_test

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestUpgradeDeviceTrust(t *testing.T) {
	for _, driver := range []string{"sqlite3", "mysql"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			prev := store.Driver()
			store.SetDriver(driver)
			t.Cleanup(func() { store.SetDriver(prev) })
			var db *sql.DB
			if driver == "mysql" {
				db = openIsolatedMySQL(t)
			} else {
				var err error
				db, err = store.Open(ctx, driver, filepath.Join(t.TempDir(), "trust.db"), 10*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := db.Close(); err != nil {
						t.Error(err)
					}
				})
			}
			if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 186); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, "INSERT INTO users (id, email, password_hash, role) VALUES (1, 'a@example.test', 'x', 'client')"); err != nil {
				t.Fatal(err)
			}
			if _, err := auth.CreateResetToken(ctx, db, 1, ""); err != nil {
				t.Fatal(err)
			}
			if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 187); err != nil {
				t.Fatal(err)
			}
			var generation, epoch int64
			var retired bool
			err := db.QueryRowContext(ctx, `SELECT trust_generation, auth_epoch, p.used_at IS NOT NULL
				FROM users u JOIN password_resets p ON p.user_id = u.id WHERE u.id = 1`).Scan(&generation, &epoch, &retired)
			if err != nil || generation != 0 || epoch != 0 || !retired {
				t.Fatalf("generation=%d epoch=%d retired=%v err=%v", generation, epoch, retired, err)
			}
		})
	}
}
