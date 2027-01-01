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
			// 5 linked another address; 7's id and address were both given to new
			// people; 9 is known only from its erasure entry.
			for _, q := range []string{
				`INSERT INTO users (id, email, password_hash, role) VALUES
					(5, 'deleted-user-5@hpg.invalid', 'x', 'client'), (6, 'here@example.test', 'x', 'client'),
					(7, 'newcomer@example.test', 'x', 'client'), (8, 'again@example.test', 'x', 'client')`,
				"INSERT INTO clients (id, user_id) VALUES (50, 5), (60, 6)",
				`INSERT INTO data_deletions (user_id, email, requested_at, completed_at) VALUES
					(5, 'gone@example.test', '2026-03-01 00:00:00', '2026-03-01 00:00:00'),
					(7, 'again@example.test', '2026-03-01 00:00:00', NULL)`,
				`INSERT INTO audit_log (id, user_id, actor_type, action, entity, entity_id, ip, user_agent, meta, created_at) VALUES
					(1, 5, 'user', 'login.success', 'auth', 'gone@example.test', NULL, NULL, NULL, '2026-02-01 00:00:00'),
					(2, NULL, 'user', 'oidc.login.denied', 'auth', 'gone@example.test', '192.0.2.1', 'ua', NULL, '2026-02-01 00:00:00'),
					(3, 5, 'user', 'oauth.link', 'user', '5', NULL, NULL, '{"email":"sso@example.test"}', '2026-02-01 00:00:00'),
					(4, NULL, 'user', 'oidc.login.denied', 'auth', 'sso@example.test', '192.0.2.1', 'ua', NULL, '2026-02-01 00:00:00'),
					(5, 1, 'user', 'client.update', 'client', '50', '198.51.100.1', NULL, '{"email":"older@example.test"}', '2026-02-01 00:00:00'),
					(6, 1, 'user', 'bulk', 'user', NULL, NULL, NULL, '{"list":["Gone@example.test","again@example.test","here@example.test"]}', '2026-02-01 00:00:00'),
					(7, 7, 'user', 'login.success', 'auth', 'again@example.test', NULL, NULL, '{"ip":"192.0.2.1"}', '2026-02-01 00:00:00'),
					(8, 1, 'user', 'gdpr.delete', 'user', '5', NULL, NULL, '{"original_email":"gone@example.test"}', '2026-03-02 00:00:00'),
					(9, 7, 'user', 'login.success', 'auth', 'newcomer@example.test', '192.0.2.7', NULL, '{"ip":"192.0.2.7"}', '2026-04-01 00:00:00'),
					(10, 8, 'user', 'login.success', 'auth', 'again@example.test', '192.0.2.8', NULL, '{"actor":"again@example.test"}', '2026-04-01 00:00:00'),
					(11, NULL, 'user', 'oidc.login.denied', 'auth', 'gone@example.test', '192.0.2.1', 'ua', NULL, '2026-04-01 00:00:00'),
					(12, 1, 'user', 'user.update', 'user', '6', NULL, NULL, '{"email":"here@example.test"}', '2026-04-01 00:00:00'),
					(13, NULL, 'user', 'sso_jump.denied', 'auth', 'entry@example.test', '192.0.2.1', NULL, NULL, '2026-04-01 00:00:00'),
					(14, 1, 'user', 'gdpr.delete', 'user', '9', NULL, NULL, '{"original_email":"entry@example.test"}', '2026-04-02 00:00:00')`,
			} {
				if _, err := db.ExecContext(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 210); err != nil {
				t.Fatal(err)
			}
			const mask5, mask7 = "deleted-user-5@hpg.invalid", "deleted-user-7@hpg.invalid"
			for _, cond := range []string{
				"id = 1 AND entity_id = '" + mask5 + "'",
				"id = 2 AND entity_id = '" + mask5 + "' AND ip IS NULL AND user_agent IS NULL",
				"id = 3 AND entity_id = '5' AND meta LIKE '%" + mask5 + "%'",
				"id = 4 AND entity_id = '" + mask5 + "' AND ip IS NULL",
				"id = 5 AND meta LIKE '%" + mask5 + "%' AND ip = '198.51.100.1'",
				"id = 6 AND meta LIKE '%" + mask5 + "%" + mask7 + "%here@example.test%'",
				"id = 7 AND entity_id = '" + mask7 + "' AND meta NOT LIKE '%192.0.2.1%'",
				"id = 8 AND entity_id = '5' AND meta IS NULL",
				"id = 9 AND entity_id = 'newcomer@example.test' AND ip = '192.0.2.7' AND meta LIKE '%192.0.2.7%'",
				"id = 10 AND entity_id = 'again@example.test' AND ip = '192.0.2.8' AND meta LIKE '%again@example.test%'",
				"id = 11 AND entity_id = '" + mask5 + "' AND ip IS NULL",
				"id = 12 AND meta LIKE '%here@example.test%'",
				"id = 13 AND entity_id = 'deleted-user-9@hpg.invalid' AND ip IS NULL",
				"id = 14 AND entity_id = '9' AND meta IS NULL",
			} {
				var n int
				if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_log WHERE "+cond).Scan(&n); err != nil || n != 1 {
					t.Errorf("not met: %s (%v)", cond, err)
				}
			}
			var left int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM data_deletions
				WHERE email <> CONCAT('deleted-user-', user_id, '@hpg.invalid')`).Scan(&left); err != nil || left != 0 {
				t.Errorf("deletion log keeps %d addresses, %v", left, err)
			}
		})
	}
}
