package proxygateway_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestMigrationAdminSelfExternalProxy(t *testing.T) {
	for _, driver := range []string{"sqlite3", "mysql"} {
		t.Run(driver, func(t *testing.T) {
			prev := store.Driver()
			store.SetDriver(driver)
			t.Cleanup(func() { store.SetDriver(prev) })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
			defer cancel()
			var db *sql.DB
			if driver == "mysql" {
				db = openIsolatedMySQL(t)
			} else {
				var err error
				db, err = store.Open(ctx, driver, filepath.Join(t.TempDir(), "plans.db"), 10*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
			}
			const backfill = 185
			if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", backfill-1); err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{
				`INSERT INTO node_groups (id, name) VALUES (1,'first'), (2,'second'), (3,'third'), (4,'fourth')`,
				`INSERT INTO resellers (id, name, slug) VALUES (7,'team','team')`,
				`INSERT INTO plans (id, name, kind, node_group_id, reseller_id, external_proxy_enabled) VALUES
				 (1,'_admin-self','npm',1,NULL,0),
				 (2,'_admin-self-2','npm',2,NULL,0),
				 (3,'_admin-self-3','npm',3,7,0),
				 (4,'_ADMIN-SELF-4','npm',4,NULL,0),
				 (5,'_admin-self-5','npm',1,NULL,0),
				 (6,'ordinary','npm',1,NULL,0)`,
			} {
				if _, err := db.ExecContext(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", backfill); err != nil {
				t.Fatal(err)
			}
			for id, want := range map[int]int{1: 1, 2: 1, 3: 0, 4: 0, 5: 0, 6: 0} {
				var got int
				if err := db.QueryRowContext(ctx, "SELECT external_proxy_enabled FROM plans WHERE id=?", id).Scan(&got); err != nil || got != want {
					t.Errorf("plan %d: external_proxy_enabled=%d, want %d, err=%v", id, got, want, err)
				}
			}
		})
	}
}
