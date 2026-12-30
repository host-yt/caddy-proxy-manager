package routes

import (
	"context"
	"database/sql"
	"log/slog"
	"testing"
	"time"
)

// lifecycleDB seeds one service with three routes: serving, manually disabled,
// and one still waiting for DNS.
func lifecycleDB(t *testing.T) *sql.DB {
	t.Helper()
	db := migratedSQLite(t)
	for _, s := range []string{
		`INSERT INTO node_groups (id, name) VALUES (1, 'g1')`,
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES (1, 'edge1', 'http://127.0.0.1:1', 1, 1)`,
		`INSERT INTO plans (id, name, node_group_id, ssl_enabled, websocket_enabled) VALUES (1, 'p1', 1, 1, 1)`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id, status)
		   VALUES (1, 1, 'svc', '10.0.0.9', 10000, 20000, 1, 1, 'active')`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme,
		   ssl_enabled, status, kind, domain_verified)
		   VALUES (10, 1, 1, 'serving.example', 10001, 'http', 1, 'active', 'proxy', 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme,
		   ssl_enabled, status, kind, domain_verified)
		   VALUES (11, 1, 1, 'offbyhand.example', 10002, 'http', 1, 'disabled', 'proxy', 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme,
		   ssl_enabled, status, kind, domain_verified)
		   VALUES (12, 1, 1, 'waiting.example', 10003, 'http', 1, 'pending_dns', 'proxy', 1)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("seed %q: %v", s, err)
		}
	}
	return db
}

func routeState(t *testing.T, db *sql.DB, id int64) (status, reason string) {
	t.Helper()
	if err := db.QueryRow(
		"SELECT status, COALESCE(disabled_reason,'') FROM routes WHERE id = ?", id).Scan(&status, &reason); err != nil {
		t.Fatalf("route %d: %v", id, err)
	}
	return
}

// HPG-007: suspend never deletes a route, and it records WHY each route is off
// so resume can tell its own work apart from an operator's.
func TestSuspendResumeKeepsManualDisablesOff(t *testing.T) {
	db := lifecycleDB(t)
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	ctx := context.Background()

	if err := svc.SuspendService(ctx, 1); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM routes WHERE service_id = 1").Scan(&n); err != nil || n != 3 {
		t.Fatalf("routes after suspend = %d (err %v), want all 3 rows kept", n, err)
	}
	if st, rs := routeState(t, db, 10); st != "disabled" || rs != DisabledByServiceSuspend {
		t.Errorf("serving route = %s/%s, want disabled/service_suspended", st, rs)
	}
	if st, rs := routeState(t, db, 11); st != "disabled" || rs != "" {
		t.Errorf("manually disabled route = %s/%s, want it untouched", st, rs)
	}

	if err := svc.ResumeService(ctx, 1); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if st, rs := routeState(t, db, 10); st != "active" || rs != "" {
		t.Errorf("suspended route after resume = %s/%s, want active with no reason", st, rs)
	}
	if st, _ := routeState(t, db, 11); st != "disabled" {
		t.Errorf("manually disabled route after resume = %s, want it still disabled", st)
	}
	var svcStatus string
	if err := db.QueryRow("SELECT status FROM services WHERE id = 1").Scan(&svcStatus); err != nil || svcStatus != "active" {
		t.Errorf("service status = %q (err %v), want active", svcStatus, err)
	}
}

// Terminate is the terminal form: routes stop serving, rows survive, and the
// service can neither suspend nor resume afterwards.
func TestTerminateServiceIsFinal(t *testing.T) {
	db := lifecycleDB(t)
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	ctx := context.Background()

	if err := svc.TerminateService(ctx, 1); err != nil {
		t.Fatalf("terminate: %v", err)
	}
	if st, rs := routeState(t, db, 10); st != "disabled" || rs != DisabledByServiceTerminated {
		t.Errorf("route = %s/%s, want disabled/service_terminated", st, rs)
	}
	if err := svc.ResumeService(ctx, 1); err != ErrServiceTerminated {
		t.Errorf("resume of a terminated service = %v, want ErrServiceTerminated", err)
	}
}

// The periodic reconcile used to walk a suspended service's route back to
// serving. advanceRoute now refuses it before any DNS work.
func TestAdvanceRouteHoldsRouteOfSuspendedService(t *testing.T) {
	db := lifecycleDB(t)
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	ctx := context.Background()

	if _, err := db.Exec("UPDATE services SET status = 'suspended' WHERE id = 1"); err != nil {
		t.Fatal(err)
	}
	svc.advanceRoute(ctx, 12) // pending_dns route of the suspended service
	if st, rs := routeState(t, db, 12); st != "disabled" || rs != DisabledByServiceSuspend {
		t.Errorf("route = %s/%s, want disabled/service_suspended", st, rs)
	}
}

func TestAdvanceRouteRetriesServiceLookup(t *testing.T) {
	db := lifecycleDB(t)
	svc := &Service{DB: db, Logger: slog.Default()}
	if _, err := db.Exec("ALTER TABLE services RENAME COLUMN status TO unavailable"); err != nil {
		t.Fatal(err)
	}
	svc.advanceRoute(t.Context(), 12)
	if st, reason := routeState(t, db, 12); st != "pending_dns" || reason != "" {
		t.Fatalf("after lookup error: %s/%s", st, reason)
	}
	if _, err := db.Exec("ALTER TABLE services RENAME COLUMN unavailable TO status"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET domain_verified=0, updated_at=datetime('now','-2 minutes') WHERE id=12"); err != nil {
		t.Fatal(err)
	}
	svc.Reconcile(t.Context())
	var msg string
	if err := db.QueryRow("SELECT last_error FROM routes WHERE id=12").Scan(&msg); err != nil || msg != "domain ownership not verified" {
		t.Fatalf("retry: last_error=%q, err=%v", msg, err)
	}
}

func TestSuspendMissingService(t *testing.T) {
	db := lifecycleDB(t)
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	if err := svc.SuspendService(context.Background(), 4242); err != ErrServiceNotFound {
		t.Errorf("err = %v, want ErrServiceNotFound", err)
	}
}

// cancelledCtx keeps post-commit node pushes from dialling the fake node.
func cancelledCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// An operator-disabled route must not be re-enabled by an owner's DNS re-check
// or by Reconcile: advanceRoute leaves it disabled.
func TestAdvanceRouteKeepsOperatorDisabledRoute(t *testing.T) {
	db := lifecycleDB(t)
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	svc.advanceRoute(ctx, 11) // verified, disabled by hand, service active
	if st, _ := routeState(t, db, 11); st != "disabled" {
		t.Errorf("route = %s, want it still disabled", st)
	}
}

// Deleting a service must not leave its streams deployed: the stream rows
// cascade with the service, so their node has to be marked for a rebuild in
// the same transaction, and its routes go through Delete (node counters).
func TestDeleteServiceRebuildsStreamNodes(t *testing.T) {
	db := lifecycleDB(t)
	db.SetMaxOpenConns(1) // the pragma is per connection; production DSNs set it
	for _, q := range []string{
		`PRAGMA foreign_keys = ON`,
		`UPDATE caddy_nodes SET current_routes = 3 WHERE id = 1`,
		`INSERT INTO caddy_nodes (id, name, api_url, is_enabled, node_group_id) VALUES (2, 'edge2', 'http://127.0.0.1:1', 1, 1)`,
		`INSERT INTO stream_routes (id, service_id, caddy_node_id, protocol, listen_port, upstream_port, status)
		   VALUES (1, 1, 2, 'tcp', 25565, 25565, 'active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	ctx := context.Background()
	if err := svc.DeleteService(ctx, 1); err != nil {
		t.Fatalf("delete: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM stream_routes WHERE service_id = 1`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("streams left = %d (err %v), want 0", n, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM node_push_pending WHERE node_id = 2`).Scan(&n); err != nil || n != 1 {
		t.Errorf("stream node push markers = %d (err %v), want 1", n, err)
	}
	if err := db.QueryRow(`SELECT current_routes FROM caddy_nodes WHERE id = 1`).Scan(&n); err != nil || n != 0 {
		t.Errorf("node 1 current_routes = %d (err %v), want 0", n, err)
	}
	if err := svc.DeleteService(ctx, 1); err != ErrServiceNotFound {
		t.Errorf("second delete = %v, want ErrServiceNotFound", err)
	}
}

// Two overlapping deletes of one route both pass the ownership read; only the
// one whose DELETE removed the row may release the node counter.
func TestDeleteLosingRaceKeepsCounters(t *testing.T) {
	db := lifecycleDB(t)
	for _, q := range []string{
		`UPDATE caddy_nodes SET current_routes = 3 WHERE id = 1`,
		// The row is still there for the read, but the DELETE finds nothing:
		// what the second of two concurrent deletes sees.
		`CREATE TRIGGER lost_race BEFORE DELETE ON routes WHEN OLD.id = 10 BEGIN SELECT RAISE(IGNORE); END`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	if err := svc.Delete(context.Background(), 0, 10); err != sql.ErrNoRows {
		t.Errorf("delete = %v, want sql.ErrNoRows", err)
	}
	var n int
	if err := db.QueryRow(`SELECT current_routes FROM caddy_nodes WHERE id = 1`).Scan(&n); err != nil || n != 3 {
		t.Errorf("current_routes = %d (err %v), want 3", n, err)
	}
}

func TestDeleteClientRollsBackBeforeRetry(t *testing.T) {
	db := newPushTestDB(t)
	seedCapacityFixture(t, db, 3)
	ctx := t.Context()
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'other@example.com', 'x', 'client')`,
		`INSERT INTO email_verifications (user_id, token_hash, expires_at)
		 VALUES (1, 'old', CURRENT_TIMESTAMP), (2, 'keep', CURRENT_TIMESTAMP)`,
		`INSERT INTO idempotency_keys (idem_key, user_id, method, path, response_body, expires_at)
		 VALUES ('same', 1, 'POST', '/', 'old', CURRENT_TIMESTAMP), ('same', 2, 'POST', '/', 'keep', CURRENT_TIMESTAMP)`,
		`INSERT INTO routes (service_id, caddy_node_id, domain, upstream_port) VALUES (1, 1, 'one.example', 10001)`,
		"UPDATE caddy_nodes SET current_routes = 1",
		`CREATE TRIGGER stop_delete BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT, 'busy'); END`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.DeleteClient(ctx, 1, 1, "a@b.c"); err == nil {
		t.Fatal("expected a failed deletion")
	}
	var routes, slots, pending int
	if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM routes), current_routes,
		(SELECT COUNT(*) FROM node_push_pending) FROM caddy_nodes`).Scan(&routes, &slots, &pending); err != nil {
		t.Fatal(err)
	}
	if routes != 1 || slots != 1 || pending != 0 {
		t.Fatalf("after rollback: routes=%d slots=%d pending=%d", routes, slots, pending)
	}
	checkLoginRows := func(want int) {
		t.Helper()
		for _, table := range []string{"email_verifications", "idempotency_keys"} {
			var deleted, other int
			//nolint:gosec // Table names come from the fixed test list above.
			if err := db.QueryRow("SELECT SUM(user_id = 1), SUM(user_id = 2) FROM "+table).Scan(&deleted, &other); err != nil {
				t.Fatal(err)
			}
			if deleted != want || other != 1 {
				t.Fatalf("%s rows = (%d, %d), want (%d, 1)", table, deleted, other, want)
			}
		}
	}
	checkLoginRows(1)
	if _, err := db.Exec("DROP TRIGGER stop_delete"); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteClient(ctx, 1, 1, "a@b.c"); err != nil {
		t.Fatal(err)
	}
	checkLoginRows(0)
	if err := svc.DeleteClient(ctx, 1, 1, "a@b.c"); err != sql.ErrNoRows {
		t.Fatalf("repeat delete = %v", err)
	}
}

func TestDeleteClientReleasesSharedNodesOnceInOrder(t *testing.T) {
	db := newPushTestDB(t)
	seedCapacityFixture(t, db, 10)
	for _, q := range []string{
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		 VALUES (2, 1, 'second', '10.9.9.8', 10000, 20000, 1, 1)`,
		`UPDATE caddy_nodes SET current_routes = 5 WHERE id = 1`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, current_routes)
		 VALUES (2, 'edge2', 'http://127.0.0.1:2', 1, 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port)
		 VALUES (10, 1, 2, 'first.example', 10001), (11, 2, 1, 'second.example', 10002),
		        (12, 2, 1, 'third.example', 10003)`,
		`INSERT INTO route_node_assignments (route_id, node_id) VALUES (10, 2), (10, 1), (11, 1), (11, 2)`,
		`CREATE TABLE counter_writes (node_id INTEGER, remaining INTEGER)`,
		`CREATE TRIGGER record_counter AFTER UPDATE OF current_routes ON caddy_nodes
		 BEGIN INSERT INTO counter_writes VALUES (NEW.id, NEW.current_routes); END`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	if err := svc.DeleteClient(t.Context(), 1, 1, "a@b.c"); err != nil {
		t.Fatal(err)
	}
	// Node 1 releases three slots. Node 2 has a stale low counter and clamps at zero.
	var writes string
	if err := db.QueryRow(`SELECT group_concat(node_id || ':' || remaining)
		FROM (SELECT * FROM counter_writes ORDER BY rowid)`).Scan(&writes); err != nil || writes != "1:2,2:0" {
		t.Fatalf("counter writes = %q, want 1:2,2:0 (err %v)", writes, err)
	}
}

func TestLockCreateOwnerRejectsMovedService(t *testing.T) {
	db := newPushTestDB(t)
	seedCapacityFixture(t, db, 3)
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'new@example.com', 'x', 'client')`,
		`INSERT INTO clients (id, user_id) VALUES (2, 2)`,
		`UPDATE services SET client_id = 2 WHERE id = 1`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockCreateOwner(t.Context(), tx, 1, 1); err != ErrServiceNotYours {
		t.Fatalf("old owner = %v, want ErrServiceNotYours", err)
	}
	if err := lockCreateOwner(t.Context(), tx, 2, 1); err != nil {
		t.Fatal(err)
	}
}
