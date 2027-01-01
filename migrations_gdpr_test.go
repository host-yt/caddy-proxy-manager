package proxygateway_test

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// 00210 removes the addresses that erasures before it left behind.
func TestUpgradeScrubsErasedEmails(t *testing.T) {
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
				db, err = store.Open(ctx, driver, filepath.Join(t.TempDir(), "gdpr.db"), 10*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
			}
			if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 209); err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{
				"INSERT INTO data_deletions (user_id, email) VALUES (5, 'gone@example.test')",
				`INSERT INTO audit_log (id, user_id, actor_type, action, entity, entity_id, meta) VALUES
					(1, 1, 'user', 'gdpr.delete', 'user', '5', '{"original_email":"gone@example.test"}'),
					(2, 5, 'user', 'login.success', 'auth', 'gone@example.test', NULL),
					(3, 6, 'user', 'login.success', 'auth', 'here@example.test', NULL),
					(4, 1, 'user', 'user.update', 'user', '6', '{"email":"here@example.test"}')`,
			} {
				if _, err := db.ExecContext(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 210); err != nil {
				t.Fatal(err)
			}
			for q, want := range map[string]int{
				"SELECT COUNT(*) FROM data_deletions WHERE email = 'deleted-user-5@hpg.invalid'":           1,
				"SELECT COUNT(*) FROM audit_log WHERE id = 1 AND meta IS NULL AND entity_id = '5'":         1,
				"SELECT COUNT(*) FROM audit_log WHERE id = 2 AND entity_id = 'deleted-user-5@hpg.invalid'": 1,
				"SELECT COUNT(*) FROM audit_log WHERE id = 3 AND entity_id = 'here@example.test'":          1,
				"SELECT COUNT(*) FROM audit_log WHERE id = 4 AND meta LIKE '%here@example.test%'":          1,
			} {
				var n int
				if err := db.QueryRowContext(ctx, q).Scan(&n); err != nil || n != want {
					t.Errorf("%s: %d, %v", q, n, err)
				}
			}
		})
	}
}
