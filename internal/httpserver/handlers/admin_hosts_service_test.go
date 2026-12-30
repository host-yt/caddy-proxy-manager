package handlers

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/host-yt/caddy-proxy-manager/internal/quota"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestEnsureAdminServicePicksPortRange(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		"CREATE TABLE plans (id INTEGER PRIMARY KEY, reseller_id INTEGER)",
		"INSERT INTO plans VALUES (1,NULL),(2,NULL)",
		`CREATE TABLE services (id INTEGER PRIMARY KEY AUTOINCREMENT, client_id INT, name TEXT, backend_ip TEXT,
		   allowed_port_start INT, allowed_port_end INT, plan_id INT, node_group_id INT, status TEXT)`,
		`INSERT INTO services (client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id, status) VALUES
		   (1,'a','10.0.0.1',80,80,1,1,'active'), (1,'b','10.0.0.1',5000,5000,1,1,'active')`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, reseller_id INTEGER)`,
		`INSERT INTO clients (id, reseller_id) VALUES (1, NULL)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(tx)
	for _, c := range []struct {
		port int
		want int64
	}{{80, 1}, {5000, 2}, {0, 1}, {8080, 3}} { // 8080 matches nothing: new service
		got, err := ensureAdminService(ctx, tx, nil, 1, "10.0.0.1", c.port, 1, 1)
		if err != nil || got != c.want {
			t.Fatalf("port %d: got %d err %v, want %d", c.port, got, err, c.want)
		}
	}
	// Same backend and port in another node group: never reuse the group-1
	// service, or the route would land on group-1 nodes.
	got, err := ensureAdminService(ctx, tx, nil, 1, "10.0.0.1", 80, 2, 2)
	if err != nil || got != 4 {
		t.Fatalf("group 2: got %d err %v, want a new service 4", got, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var group int64
	if err := db.QueryRow("SELECT node_group_id FROM services WHERE id = ?", got).Scan(&group); err != nil || group != 2 {
		t.Fatalf("new service group = %d (err %v), want 2", group, err)
	}
}

// Self-provisioning a new backend creates a service; for a reseller-owned
// self-client it must respect the reseller's service cap like any other create.
func TestEnsureAdminServiceEnforcesResellerServiceCap(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`CREATE TABLE services (id INTEGER PRIMARY KEY AUTOINCREMENT, client_id INT, name TEXT, backend_ip TEXT,
		   allowed_port_start INT, allowed_port_end INT, plan_id INT, node_group_id INT, status TEXT)`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, reseller_id INTEGER)`,
		`CREATE TABLE resellers (id INTEGER PRIMARY KEY, reseller_plan_id INTEGER, overselling_allowed INTEGER)`,
		`CREATE TABLE reseller_plans (id INTEGER PRIMARY KEY, max_clients INT, max_services_total INT, max_domains_total INT)`,
		`CREATE TABLE plans (id INTEGER PRIMARY KEY, max_domains INT, kind TEXT, reseller_id INTEGER)`,
		`INSERT INTO clients (id, reseller_id) VALUES (2, 7)`,
		`INSERT INTO resellers (id, reseller_plan_id, overselling_allowed) VALUES (7, 1, 0)`,
		`INSERT INTO reseller_plans (id, max_clients, max_services_total, max_domains_total) VALUES (1, 0, 1, 0)`,
		`INSERT INTO plans (id, max_domains, kind) VALUES (1, 1000000, 'npm')`,
		`INSERT INTO services (client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id, status)
		   VALUES (2, 'a', '10.0.0.1', 1, 65535, 1, 1, 'active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	q := &quota.Service{DB: func() *sql.DB { return db }}
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(tx)
	if id, err := ensureAdminService(ctx, tx, q, 2, "10.0.0.1", 80, 1, 1); err != nil || id != 1 {
		t.Fatalf("existing service reuse: id=%d err=%v", id, err)
	}
	if _, err := ensureAdminService(ctx, tx, q, 2, "10.0.0.2", 80, 1, 1); !errors.Is(err, quota.ErrServiceQuota) {
		t.Fatalf("new backend over the service cap: err=%v, want ErrServiceQuota", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM services").Scan(&n)
	if n != 1 {
		t.Fatalf("services = %d, want 1 (rejected insert must not commit)", n)
	}
}

func TestEnsureAdminServiceReusesWinnerAtClientLock(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE reseller_plans SET max_services_total=2 WHERE id=9")
	// Make the competing insert visible exactly as this request obtains
	// the client lock. The winner consumed the last subscription slot.
	setMTLSSQLHook(t, func(exec func(string) error, query string) error {
		if strings.Contains(query, "SELECT c.reseller_id, p.reseller_id FROM clients") {
			return exec(`INSERT INTO services (id,client_id,name,backend_ip,allowed_port_start,allowed_port_end,plan_id,node_group_id)
				VALUES (2,1,'winner','10.0.0.2',1,65535,1,1)`)
		}
		return nil
	})
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(tx)
	id, err := ensureAdminService(context.Background(), tx, &quota.Service{}, 1, "10.0.0.2", 80, 1, 1)
	if err != nil || id != 2 {
		t.Fatalf("expected to reuse the winner, got id=%d err=%v", id, err)
	}
	var n, winners int
	if err := tx.QueryRow("SELECT COUNT(*), SUM(name='winner') FROM services").Scan(&n, &winners); err != nil || n != 2 || winners != 1 {
		t.Fatalf("services=%d winners=%d err=%v, want 2 services including the winner", n, winners, err)
	}
}
