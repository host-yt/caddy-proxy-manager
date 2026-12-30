package store

import (
	"crypto/rand"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "modernc.org/sqlite"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
)

func TestTelemetryTriggerPrivileges(t *testing.T) {
	// Model the MariaDB grant tables without needing permission to manage database users.
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("ATTACH DATABASE ':memory:' AS information_schema")
	exec("CREATE TABLE information_schema.USER_PRIVILEGES (GRANTEE, PRIVILEGE_TYPE)")
	exec("CREATE TABLE information_schema.SCHEMA_PRIVILEGES (GRANTEE, PRIVILEGE_TYPE, TABLE_SCHEMA)")
	exec("CREATE TABLE information_schema.TABLE_PRIVILEGES (GRANTEE, PRIVILEGE_TYPE, TABLE_SCHEMA, TABLE_NAME)")
	exec("CREATE TABLE information_schema.ENABLED_ROLES (ROLE_NAME, ROLE_HOST)")
	const grantee = "'panel'@'%'"
	check := func(want bool) {
		t.Helper()
		err := checkTriggerPrivilege(ctx, conn, "panel@%", "hostyt_proxy", true)
		if (err == nil) != want || (err != nil && !strings.Contains(err.Error(), "TRIGGER on hostyt_proxy.*")) {
			t.Fatalf("want allowed=%v, got %v", want, err)
		}
	}
	exec("INSERT INTO information_schema.USER_PRIVILEGES VALUES (?, 'TRIGGER'), (?, 'CREATE')", "'other'@'%'", grantee)
	exec("INSERT INTO information_schema.SCHEMA_PRIVILEGES VALUES (?, 'TRIGGER', 'other')", grantee)
	exec("INSERT INTO information_schema.TABLE_PRIVILEGES VALUES (?, 'TRIGGER', 'hostyt_proxy', 'routes')", grantee)
	check(false)
	exec("INSERT INTO information_schema.TABLE_PRIVILEGES VALUES (?, 'TRIGGER', 'hostyt_proxy', 'route_node_assignments')", grantee)
	check(true)
	exec("DELETE FROM information_schema.TABLE_PRIVILEGES")
	exec("INSERT INTO information_schema.SCHEMA_PRIVILEGES VALUES (?, 'TRIGGER', 'hostyt_proxy')", grantee)
	check(true)
	exec("DELETE FROM information_schema.SCHEMA_PRIVILEGES")
	exec("INSERT INTO information_schema.USER_PRIVILEGES VALUES (?, 'TRIGGER')", grantee)
	check(true)
}

func TestTriggerGrantScope(t *testing.T) {
	for _, tc := range []struct {
		grant, schema, table string
	}{
		{"GRANT ALL PRIVILEGES ON *.* TO `admin`", "*", "*"},
		{"GRANT SELECT, TRIGGER, UPDATE ON `panel``db`.* TO `ops`", "panel`db", "*"},
		{"GRANT TRIGGER ON `panel`.`routes` TO `ops`@`%`", "panel", "routes"},
		{"GRANT TRIGGER ON panel.route_node_assignments TO ops", "panel", "route_node_assignments"},
		{"GRANT SELECT ON `panel`.* TO `TRIGGER`", "", ""},
		{"GRANT `TRIGGER` TO `panel`@`%`", "", ""},
		{"GRANT ALL PRIVILEGES ON PROCEDURE `panel`.`routes` TO `ops`", "", ""},
	} {
		schema, table, ok := triggerGrantScope(tc.grant)
		if ok != (tc.schema != "") || schema != tc.schema || table != tc.table {
			t.Errorf("%s: got schema=%q table=%q ok=%v", tc.grant, schema, table, ok)
		}
	}
}

func TestTriggerPartialRevokes(t *testing.T) {
	const global = "GRANT SELECT, TRIGGER ON *.* TO `panel`@`%`"
	const restricted = "REVOKE SELECT, TRIGGER ON `hostyt_proxy`.* FROM `panel`@`%`"
	const routes = "GRANT TRIGGER ON `hostyt_proxy`.`routes` TO `panel`@`%`"
	const assignments = "GRANT TRIGGER ON `hostyt_proxy`.`route_node_assignments` TO `panel`@`%`"
	for _, tc := range []struct {
		name   string
		grants []string
		fold   bool
		want   bool
	}{
		{"global then restriction", []string{global, restricted}, false, false},
		{"restriction first", []string{restricted, global}, false, false},
		{"other database", []string{global, "REVOKE TRIGGER ON other.* FROM panel"}, false, true},
		{"other privilege", []string{global, "REVOKE SELECT ON hostyt_proxy.* FROM panel"}, false, true},
		{"one table", []string{global, restricted, routes}, false, false},
		{"both tables", []string{global, restricted, assignments, routes}, false, true},
		{"literal percent", []string{"GRANT TRIGGER ON `hostyt%`.* TO panel"}, false, false},
		{"schema grant", []string{"GRANT TRIGGER ON `hostyt_proxy`.* TO panel"}, false, true},
		{"case insensitive", []string{global, "REVOKE TRIGGER ON HOSTYT_PROXY.* FROM panel"}, true, false},
		{"case sensitive", []string{global, "REVOKE TRIGGER ON HOSTYT_PROXY.* FROM panel"}, false, true},
	} {
		if got := allowsTriggerWithPartialRevokes(tc.grants, "hostyt_proxy", tc.fold); got != tc.want {
			t.Errorf("%s: allowed=%v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestTelemetryTriggerPartialRevokeMySQL(t *testing.T) {
	db := openIsolatedMySQLTestDB(t)
	ctx := t.Context()
	var schema, version string
	if err := db.QueryRowContext(ctx, "SELECT DATABASE(), VERSION()").Scan(&schema, &version); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(version, "MariaDB") {
		t.Skip("partial revocations require MySQL")
	}
	// Never change the grant semantics of other accounts on a shared server.
	var enabled bool
	if err := db.QueryRowContext(ctx, "SELECT @@GLOBAL.partial_revokes").Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if !enabled {
		t.Skip("requires MySQL started with --partial-revokes=ON")
	}
	cfg, err := mysql.ParseDSN(os.Getenv("TEST_DB_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName, cfg.User, cfg.Passwd = schema, fmt.Sprintf("hpg_user_%d", time.Now().UnixNano()), rand.Text()
	account := "'" + cfg.User + "'@'%'"
	exec := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE USER " + account + " IDENTIFIED BY '" + cfg.Passwd + "'")
	t.Cleanup(func() {
		if _, err := db.Exec("DROP USER " + account); err != nil {
			t.Errorf("drop temporary user %s: %v", account, err)
		}
	})
	exec("GRANT SELECT, CREATE, INSERT ON " + schema + ".* TO " + account)
	exec("GRANT TRIGGER ON *.* TO " + account)

	panel, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer panel.Close()
	// Reconnect after REVOKE so the migration sees the new restrictions.
	panel.SetMaxIdleConns(0)
	conn, err := panel.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = checkTriggerPrivilege(ctx, conn, cfg.User+"@%", schema, false)
	conn.Close()
	if err != nil {
		t.Fatalf("unrestricted global grant rejected: %v", err)
	}
	exec("REVOKE TRIGGER ON " + schema + ".* FROM " + account)
	prev := Driver()
	SetDriver("mysql")
	defer SetDriver(prev)
	err = RunMigrations(ctx, panel, proxygateway.MigrationsFS, "migrations")
	if err == nil || !strings.Contains(err.Error(), "migration requires TRIGGER on "+schema+".*") {
		t.Fatalf("expected preflight rejection, got %v", err)
	}
	var tables int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()").Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("schema after failed preflight: tables=%d err=%v", tables, err)
	}
}

func TestTelemetryTriggerEnabledRoleMySQL(t *testing.T) {
	db := openIsolatedMySQLTestDB(t)
	ctx := t.Context()
	var schema, version string
	if err := db.QueryRowContext(ctx, "SELECT DATABASE(), VERSION()").Scan(&schema, &version); err != nil {
		t.Fatal(err)
	}
	mariaDB := strings.Contains(version, "MariaDB")
	suffix := time.Now().UnixNano()
	user := fmt.Sprintf("hpg_user_%d", suffix)
	role := fmt.Sprintf("hpg_role_%d", suffix)
	account := "'" + user + "'@'%'"
	cfg, err := mysql.ParseDSN(os.Getenv("TEST_DB_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName, cfg.User, cfg.Passwd = schema, user, rand.Text()
	exec := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TABLE routes (id INT)")
	exec("CREATE TABLE route_node_assignments (id INT)")
	exec("CREATE ROLE " + role)
	t.Cleanup(func() { _, _ = db.Exec("DROP ROLE " + role) })
	exec("CREATE USER " + account + " IDENTIFIED BY '" + cfg.Passwd + "'")
	t.Cleanup(func() { _, _ = db.Exec("DROP USER " + account) })
	exec("GRANT SELECT ON " + schema + ".* TO " + account)
	exec("GRANT TRIGGER ON " + schema + ".* TO " + role)
	exec("GRANT " + role + " TO " + account)

	panel, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer panel.Close()
	conn, err := panel.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var matched string
	if err := conn.QueryRowContext(ctx, "SELECT CURRENT_USER()").Scan(&matched); err != nil {
		t.Fatal(err)
	}
	check := func(active string, allowed bool) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, "SET ROLE "+active); err != nil {
			t.Fatal(err)
		}
		err := checkTriggerPrivilege(ctx, conn, matched, schema, mariaDB)
		if (err == nil) != allowed || (err != nil && !strings.Contains(err.Error(), "migration requires TRIGGER")) {
			t.Fatalf("role %s: want allowed=%v, got %v", active, allowed, err)
		}
	}
	check("NONE", false)
	check(role, true)
	if _, err := conn.ExecContext(ctx, "CREATE TRIGGER test_role BEFORE INSERT ON routes FOR EACH ROW SET @test_role = 1"); err != nil {
		t.Fatal(err)
	}
	// Remove the definer dependency before dropping the temporary user.
	exec("DROP TRIGGER test_role")
	check("NONE", false)
	exec("REVOKE TRIGGER ON " + schema + ".* FROM " + role)
	exec("GRANT TRIGGER ON " + schema + ".routes TO " + account)
	check(role, false)
	exec("GRANT TRIGGER ON " + schema + ".route_node_assignments TO " + role)
	check("NONE", false)
	check(role, true)
}
