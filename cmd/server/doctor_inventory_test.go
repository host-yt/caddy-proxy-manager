package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func TestDoctorRequiredEnvSeparatesComposeSecrets(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("HPG_ENV_FILE", "")
	for _, v := range requiredEnv {
		t.Setenv(v.name, "configured")
	}
	t.Setenv("MARIADB_ROOT_PASSWORD", "")
	if rows := doctorRequiredEnv(); len(rows) != 1 || rows[0].status != statusPass {
		t.Fatalf("app environment should pass without database root credentials: %v", rows)
	}
	t.Setenv("DB_PASSWORD", "")
	if rows := doctorRequiredEnv(); len(rows) != 1 || rows[0].status != statusFail ||
		!strings.Contains(rows[0].detail, "DB_PASSWORD") || strings.Contains(rows[0].detail, "MARIADB_ROOT_PASSWORD") {
		t.Fatalf("app environment must still require the panel password: %v", rows)
	}
	t.Setenv("DB_PASSWORD", "configured")
	if err := os.WriteFile(".env", []byte("MARIADB_ROOT_PASSWORD=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rows := doctorRequiredEnv(); len(rows) != 1 || rows[0].status != statusFail ||
		!strings.Contains(rows[0].detail, "MARIADB_ROOT_PASSWORD") {
		t.Fatalf("Compose checkout must require the root password: %v", rows)
	}
}

// openTestDB opens a real MySQL/MariaDB DB using TEST_DB_DSN, or skips - same
// pattern as internal/domain/routes/fanout_counter_test.go.
func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DB_DSN")
	if dsn == "" {
		t.Skip("TEST_DB_DSN not set - skipping DB-backed test")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		t.Skipf("DB not reachable: %v", err)
	}
	return db
}

// TestDoctorStoredRoutesInventory proves the R0.3 read-only inventory finds a
// stored row that violates each of the three policies it audits: an HTTP
// target on loopback, a redirect_url with a disallowed placeholder, and a WAF
// directive line today's screen would drop. Requires TEST_DB_DSN.
func TestDoctorStoredRoutesInventory(t *testing.T) {
	db := openTestDB(t)
	// Registered first so it runs LAST (t.Cleanup is LIFO): the row-deleting
	// cleanup below must run against a still-open db, not an already-closed one.
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()

	_, _ = db.ExecContext(ctx, "SET FOREIGN_KEY_CHECKS=0")
	res, err := db.ExecContext(ctx,
		`INSERT INTO clients (user_id, display_name) VALUES (999999, 'doctor-inventory-test')`)
	if err != nil {
		t.Fatalf("insert client: %v", err)
	}
	clientID, _ := res.LastInsertId()

	res, err = db.ExecContext(ctx,
		`INSERT INTO services (client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		 VALUES (?, 'doctor-inventory-test', '10.0.0.9', 1, 65535, 9999, 9999)`, clientID)
	if err != nil {
		t.Fatalf("insert service: %v", err)
	}
	serviceID, _ := res.LastInsertId()

	domain := fmt.Sprintf("doctorinv%d.example.com", time.Now().UnixNano())
	res, err = db.ExecContext(ctx,
		`INSERT INTO routes (service_id, caddy_node_id, domain, upstream_port,
		   backend_ip_override, redirect_url, waf_enabled, waf_directives, path_prefix, sso_paths, portal_public_paths)
		 VALUES (?, 9999, ?, 80, '127.0.0.1', 'https://evil.example/{env.SECRET}', 1, 'Include /etc/evil.conf',
		         '/{file./x}', '/{env.X}', '/x}')`,
		serviceID, domain)
	if err != nil {
		t.Fatalf("insert route: %v", err)
	}
	routeID, _ := res.LastInsertId()

	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, "SET FOREIGN_KEY_CHECKS=0")
		_, _ = db.ExecContext(ctx, "DELETE FROM routes WHERE id = ?", routeID)
		_, _ = db.ExecContext(ctx, "DELETE FROM services WHERE id = ?", serviceID)
		_, _ = db.ExecContext(ctx, "DELETE FROM clients WHERE id = ?", clientID)
		_, _ = db.ExecContext(ctx, "SET FOREIGN_KEY_CHECKS=1")
	})
	_, _ = db.ExecContext(ctx, "SET FOREIGN_KEY_CHECKS=1")

	checks := doctorStoredRoutesInventory(ctx, db)

	find := func(name string) *check {
		for i := range checks {
			if checks[i].name == name {
				return &checks[i]
			}
		}
		return nil
	}

	target := find("routes: stored HTTP targets (loopback/managed-node/WG/port 2019)")
	if target == nil || target.status != statusWarn || !strings.Contains(target.detail, fmt.Sprintf("route #%d", routeID)) {
		t.Fatalf("expected the loopback backend to be flagged, got %+v", target)
	}

	ph := find("routes: stored placeholder allow-list")
	if ph == nil || ph.status != statusWarn || !strings.Contains(ph.detail, fmt.Sprintf("route #%d", routeID)) ||
		!strings.Contains(ph.detail, "env.SECRET") {
		t.Fatalf("expected the redirect_url placeholder to be flagged, got %+v", ph)
	}
	for _, field := range []string{"path_prefix", "sso_paths", "portal_public_paths"} {
		if !strings.Contains(ph.detail, field) {
			t.Errorf("missing %s in %s", field, ph.detail)
		}
	}

	waf := find("routes: stored WAF directives")
	if waf == nil || waf.status != statusWarn || !strings.Contains(waf.detail, fmt.Sprintf("route #%d", routeID)) {
		t.Fatalf("expected the WAF directive to be flagged, got %+v", waf)
	}
}

func TestDoctorSSOClientsAcrossUpgrade(t *testing.T) {
	prev := store.Driver()
	t.Cleanup(func() { store.SetDriver(prev) })
	ctx := t.Context()
	db, err := store.Open(ctx, "sqlite3", filepath.Join(t.TempDir(), "upgrade.db"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 191); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO users (id,email,password_hash,role,is_active) VALUES
		(1,'one@example.com','','client',1),(2,'two@example.com','','client',1),
		(3,'three@example.com','','client',1),(4,'four@example.com','','client',0),(5,'five@example.com','','admin',1);
		INSERT INTO oauth_identities (user_id,provider,subject) VALUES (2,'github','linked');
		INSERT INTO audit_log (user_id,actor_type,action,entity) VALUES (3,'user','oidc.login.success','auth')`); err != nil {
		t.Fatal(err)
	}
	if got := doctorSSOClients(ctx, db); len(got) != 1 || got[0].status != statusPass {
		t.Fatalf("passwords allowed: %+v", got)
	}
	if _, err := db.Exec("REPLACE INTO settings (`key`, value) VALUES ('oidc.password_login_disabled','1')"); err != nil {
		t.Fatal(err)
	}
	checkInventory := func() {
		t.Helper()
		got := doctorSSOClients(ctx, db)
		if len(got) != 1 || got[0].status != statusWarn || !strings.Contains(got[0].detail, "IDs 1 before") {
			t.Fatalf("SSO inventory: %+v", got)
		}
	}
	checkInventory()
	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 192); err != nil {
		t.Fatal(err)
	}
	checkInventory()
}

func TestDoctorTunnelTargets(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	ctx := context.Background()
	db, err := store.Open(ctx, "sqlite3", sqlitetest.MigratedCopy(t, "doctor.db"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`PRAGMA foreign_keys=OFF`,
		`INSERT INTO caddy_nodes (id,name,api_url,node_group_id,tunnel_subnet)
		 VALUES (1,'edge','http://127.0.0.1:1',1,'100.96.0.0/16')`,
		`INSERT INTO services (id,client_id,name,backend_ip,allowed_port_start,allowed_port_end,plan_id,node_group_id)
		 VALUES (1,1,'svc','100.96.0.3',1,65535,1,1)`,
		`INSERT INTO routes (id,service_id,caddy_node_id,domain,upstream_port)
		 VALUES (7,1,1,'foreign.example',80),(8,1,1,'pool.example',81)`,
		`INSERT INTO route_upstreams (route_id,host,port,enabled) VALUES (8,'10.0.0.2',81,1)`,
		`INSERT INTO stream_routes (id,service_id,caddy_node_id,protocol,listen_port,upstream_port)
		 VALUES (9,1,1,'tcp',5000,80)`,
		`INSERT INTO stream_upstreams (stream_route_id,address) VALUES (9,'10.0.0.5:80'),(9,'100.96.0.4:80')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	c := doctorTunnelTargets(ctx, db)
	if c.status != statusWarn || !strings.Contains(c.detail, "route #7") || strings.Contains(c.detail, "route #8") || !strings.Contains(c.detail, "stream #9") || !strings.Contains(c.detail, "stream upstream #9") {
		t.Fatalf("inventory=%+v", c)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM stream_routes WHERE quarantined_at IS NOT NULL").Scan(&n); err != nil || n != 0 {
		t.Fatalf("doctor changed streams: n=%d err=%v", n, err)
	}
}
