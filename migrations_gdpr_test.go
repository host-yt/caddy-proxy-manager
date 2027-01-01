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
			// people, and 8 has changed the address since; 9 is known only from its
			// erasure entry; 10 uses an address that 11 had before and has an accent
			// twin; 12 got the id of a deleted account; 14 was created by FOSSBilling,
			// which logs only the client id, and client 140 had another owner before;
			// 15 is gone and had another owner in between; 16 got its id in the second
			// the previous owner was created.
			for _, q := range []string{
				`INSERT INTO users (id, email, password_hash, role, created_at) VALUES
					(5, 'deleted-user-5@hpg.invalid', 'x', 'client', '2026-01-01 00:00:00'),
					(6, 'here@example.test', 'x', 'client', '2026-01-01 00:00:00'),
					(7, 'newcomer@example.test', 'x', 'client', '2026-04-01 00:00:00'),
					(8, 'changed@example.test', 'x', 'client', '2026-04-01 00:00:00'),
					(10, 'deleted-user-10@hpg.invalid', 'x', 'client', '2026-01-01 00:00:00'),
					(11, 'moved@example.test', 'x', 'client', '2026-01-01 00:00:00'),
					(12, 'deleted-user-12@hpg.invalid', 'x', 'client', '2026-04-03 12:00:00'),
					(14, 'deleted-user-14@hpg.invalid', 'x', 'client', '2026-04-05 00:00:00'),
					(16, 'deleted-user-16@hpg.invalid', 'x', 'client', '2026-04-10 00:00:00')`,
				`INSERT INTO clients (id, user_id, created_at) VALUES (50, 5, '2026-01-01 00:00:00'), (60, 6, '2026-01-01 00:00:00'),
					(140, 14, '2026-04-05 00:00:00')`,
				`INSERT INTO data_deletions (user_id, email, requested_at, completed_at) VALUES
					(5, 'gone@example.test', '2026-03-02 00:00:00', '2026-03-02 00:00:00'),
					(7, 'again@example.test', '2026-03-01 00:00:00', NULL),
					(10, 'JÓSE@example.test', '2026-04-03 00:00:00', '2026-04-03 00:00:00'),
					(12, 'twelve@example.test', '2026-04-04 00:00:00', '2026-04-04 00:00:00'),
					(14, 'billing@example.test', '2026-04-07 00:00:00', '2026-04-07 00:00:00'),
					(15, 'shared@example.test', '2026-04-09 00:00:00', '2026-04-09 00:00:00'),
					(16, 'sixteen@example.test', '2026-04-12 00:00:00', '2026-04-12 00:00:00')`,
				`INSERT INTO audit_log (id, user_id, actor_type, action, entity, entity_id, ip, user_agent, meta, created_at) VALUES
					(1, 5, 'user', 'login.success', 'auth', 'gone@example.test', '192.0.2.1', 'ua', NULL, '2026-02-01 00:00:00'),
					(2, NULL, 'user', 'oidc.login.denied', 'auth', 'gone@example.test', '192.0.2.1', 'ua', NULL, '2026-02-01 00:00:00'),
					(3, 5, 'user', 'oauth.link', 'user', '5', NULL, NULL, '{"email":"sso@example.test"}', '2026-02-01 00:00:00'),
					(4, NULL, 'user', 'oidc.login.denied', 'auth', 'sso@example.test', '192.0.2.1', 'ua', NULL, '2026-02-01 00:00:00'),
					(5, 1, 'user', 'client.update', 'client', '50', '198.51.100.1', NULL, '{"email":"older@example.test"}', '2026-02-01 00:00:00'),
					(6, 1, 'user', 'bulk', 'user', NULL, NULL, NULL, '{"list":["Gone@example.test","again@example.test","here@example.test"]}', '2026-02-01 00:00:00'),
					(7, 7, 'user', 'login.success', 'auth', 'again@example.test', '192.0.2.1', NULL, '{"ip":"192.0.2.1"}', '2026-02-01 00:00:00'),
					(8, 1, 'user', 'gdpr.delete', 'user', '5', NULL, NULL, '{"original_email":"gone@example.test"}', '2026-03-02 00:00:00'),
					(9, 7, 'user', 'login.success', 'auth', 'newcomer@example.test', '192.0.2.7', NULL, '{"ip":"192.0.2.7"}', '2026-04-01 00:00:00'),
					(10, 8, 'user', 'login.success', 'auth', 'again@example.test', '192.0.2.8', NULL, '{"actor":"again@example.test"}', '2026-04-01 00:00:00'),
					(11, NULL, 'user', 'oidc.login.denied', 'auth', 'gone@example.test', '192.0.2.1', 'ua', NULL, '2026-04-01 00:00:00'),
					(12, 1, 'user', 'user.update', 'user', '6', NULL, NULL, '{"email":"here@example.test"}', '2026-04-01 00:00:00'),
					(13, NULL, 'user', 'sso_jump.denied', 'auth', 'entry@example.test', '192.0.2.1', NULL, NULL, '2026-04-01 00:00:00'),
					(14, 1, 'user', 'gdpr.delete', 'user', '9', NULL, NULL, '{"original_email":"entry@example.test"}', '2026-04-02 00:00:00'),
					(15, NULL, 'user', 'oidc.login.denied', 'auth', 'again@example.test', '192.0.2.8', NULL, NULL, '2026-04-02 00:00:00'),
					(16, 11, 'user', 'login.success', 'auth', 'jóse@example.test', '192.0.2.11', NULL, NULL, '2026-04-02 00:00:00'),
					(17, 10, 'user', 'login.success', 'auth', 'JÓse@example.test', '192.0.2.10', 'ua', NULL, '2026-04-02 00:00:00'),
					(18, NULL, 'user', 'oidc.login.denied', 'auth', 'jóse@example.test', '192.0.2.10', 'ua', NULL, '2026-04-02 00:00:00'),
					(19, NULL, 'user', 'oidc.login.denied', 'auth', 'jose@example.test', '192.0.2.99', NULL, NULL, '2026-04-02 00:00:00'),
					(20, 10, 'user', 'login.success', 'auth', 'jóse@example.test', '192.0.2.10', 'ua', NULL, '2026-04-03 00:00:00'),
					(21, 1, 'user', 'gdpr.delete', 'user', '10', NULL, NULL, '{"original_email":"JÓSE@example.test"}', '2026-04-03 00:00:00'),
					(22, 10, 'user', 'late', 'x', NULL, '192.0.2.77', NULL, NULL, '2026-04-03 00:00:00'),
					(23, 12, 'user', 'login.success', 'auth', 'before@example.test', '192.0.2.12', NULL, NULL, '2026-04-03 00:00:00'),
					(24, 12, 'user', 'login.success', 'auth', 'twelve@example.test', '192.0.2.13', NULL, NULL, '2026-04-03 13:00:00'),
					(25, 1, 'user', 'gdpr.delete', 'user', 'x', NULL, NULL, '{"original_email":"odd@example.test"}', '2026-04-04 00:00:00'),
					(26, 1, 'user', 'gdpr.delete', 'user', '13', NULL, NULL, '{"note":"no address"}', '2026-04-04 00:00:00'),
					(27, 1, 'user', 'client.update', 'client', '140', NULL, NULL, '{"email":"owner@example.test"}', '2026-04-05 00:00:00'),
					(28, 1, 'api', 'fossbilling.client.create', 'client', '140', NULL, NULL, '{"email":"billing@example.test"}', '2026-04-05 00:00:00'),
					(29, NULL, 'user', 'oidc.login.denied', 'auth', 'billing@example.test', '192.0.2.14', NULL, NULL, '2026-04-06 00:00:00'),
					(30, 15, 'user', 'login.success', 'auth', 'shared@example.test', '192.0.2.15', NULL, NULL, '2026-04-08 00:00:00'),
					(31, 15, 'user', 'login.success', 'auth', 'between@example.test', '192.0.2.16', NULL, NULL, '2026-04-08 01:00:00'),
					(32, 15, 'user', 'login.success', 'auth', 'shared@example.test', '192.0.2.17', NULL, NULL, '2026-04-08 02:00:00'),
					(33, 1, 'user', 'client.create', 'client', '16', NULL, NULL, '{"email":"holder@example.test"}', '2026-04-10 00:00:00'),
					(34, 16, 'user', 'login.success', 'auth', 'holder@example.test', '192.0.2.18', NULL, NULL, '2026-04-10 00:00:00'),
					(35, 16, 'user', 'login.success', 'auth', 'sixteen@example.test', '192.0.2.19', NULL, NULL, '2026-04-11 00:00:00')`,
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
				"id = 1 AND entity_id = '" + mask5 + "' AND ip IS NULL AND user_agent IS NULL",
				"id = 2 AND entity_id = '" + mask5 + "' AND ip IS NULL AND user_agent IS NULL",
				"id = 3 AND entity_id = '5' AND meta LIKE '%" + mask5 + "%'",
				"id = 4 AND entity_id = 'sso@example.test' AND ip = '192.0.2.1'",
				"id = 5 AND meta LIKE '%" + mask5 + "%' AND ip = '198.51.100.1'",
				"id = 6 AND meta LIKE '%" + mask5 + "%again@example.test%here@example.test%'",
				"id = 7 AND entity_id = '" + mask7 + "' AND ip IS NULL AND meta IS NULL",
				"id = 8 AND entity_id = '5' AND meta IS NULL",
				"id = 9 AND entity_id = 'newcomer@example.test' AND ip = '192.0.2.7' AND meta LIKE '%192.0.2.7%'",
				"id = 10 AND entity_id = 'again@example.test' AND ip = '192.0.2.8' AND meta LIKE '%again@example.test%'",
				"id = 11 AND entity_id = 'gone@example.test' AND ip = '192.0.2.1'",
				"id = 12 AND meta LIKE '%here@example.test%'",
				"id = 13 AND entity_id = 'entry@example.test' AND ip = '192.0.2.1'",
				"id = 14 AND entity_id = '9' AND meta IS NULL",
				"id = 15 AND entity_id = 'again@example.test' AND ip = '192.0.2.8'",
				"id = 16 AND entity_id = 'jóse@example.test' AND ip = '192.0.2.11'",
				"id = 17 AND entity_id = 'deleted-user-10@hpg.invalid' AND ip IS NULL",
				"id = 18 AND entity_id = 'deleted-user-10@hpg.invalid' AND ip IS NULL",
				"id = 19 AND entity_id = 'jose@example.test' AND ip = '192.0.2.99'",
				"id = 20 AND entity_id = 'deleted-user-10@hpg.invalid' AND ip IS NULL",
				"id = 21 AND meta IS NULL",
				"id = 22 AND ip = '192.0.2.77'",
				"id = 23 AND entity_id = 'before@example.test' AND ip = '192.0.2.12'",
				"id = 24 AND entity_id = 'deleted-user-12@hpg.invalid' AND ip IS NULL",
				"id = 25 AND meta LIKE '%odd@example.test%'",
				"id = 26 AND meta LIKE '%no address%'",
				"id = 27 AND meta LIKE '%owner@example.test%'",
				"id = 28 AND meta LIKE '%deleted-user-14@hpg.invalid%'",
				"id = 29 AND entity_id = 'deleted-user-14@hpg.invalid' AND ip IS NULL",
				"id = 30 AND entity_id = 'shared@example.test' AND ip = '192.0.2.15'",
				"id = 31 AND entity_id = 'between@example.test' AND ip = '192.0.2.16'",
				"id = 32 AND entity_id = 'deleted-user-15@hpg.invalid' AND ip IS NULL",
				"id = 33 AND meta LIKE '%holder@example.test%'",
				"id = 34 AND entity_id = 'holder@example.test' AND ip = '192.0.2.18'",
				"id = 35 AND entity_id = 'deleted-user-16@hpg.invalid' AND ip IS NULL",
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
