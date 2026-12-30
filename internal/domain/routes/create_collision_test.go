package routes

import (
	"context"
	"errors"
	"testing"
)

// TestCreate_RefusesForeignTenantHost: a verified host of another tenant (any
// path, primary or alias) cannot be claimed, even from admin context.
func TestCreate_RefusesForeignTenantHost(t *testing.T) {
	db := newPushTestDB(t)
	seedCapacityFixture(t, db, 50)
	for _, q := range []string{
		`UPDATE plans SET path_routing_enabled = 1`,
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'b@b.c', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 2, 'other')`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		 VALUES (2, 2, 'svc2', '10.9.9.8', 10000, 20000, 1, 1)`,
		`INSERT INTO routes (service_id, caddy_node_id, domain, path_prefix, upstream_port, status, domain_verified, aliases, aliases_verified)
		 VALUES (2, 1, 'taken.example', '', 10001, 'active', 1, 'alias.example,pending.example', 'alias.example')`,
		`INSERT INTO routes (service_id, caddy_node_id, domain, path_prefix, upstream_port, status, domain_verified)
		 VALUES (2, 1, 'squat.example', '', 10002, 'pending_dns', 0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	svc := newMTLSCreateSvc(t, db)
	port := 10010
	try := func(domain, path string) error {
		port++
		_, err := svc.Create(context.Background(), 0, CreateInput{
			ServiceID: 1, UpstreamPort: port, Domain: domain, PathPrefix: path,
		})
		return err
	}
	for _, c := range []struct{ domain, path string }{
		{"taken.example", "/api"}, {"alias.example", ""}, {"taken.example", ""},
	} {
		if err := try(c.domain, c.path); !errors.Is(err, ErrDomainTaken) {
			t.Errorf("%s%s: err = %v, want ErrDomainTaken", c.domain, c.path, err)
		}
	}
	// A trusted create can proceed without deleting a pending claim.
	if err := try("squat.example", ""); err != nil {
		t.Errorf("platform create: %v", err)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM routes WHERE domain='squat.example'").Scan(&count); err != nil || count != 2 {
		t.Fatalf("claims = %d, err = %v", count, err)
	}
	// An alias the other tenant never proved is not served, so it does not
	// reserve the hostname.
	if err := try("pending.example", ""); err != nil {
		t.Errorf("unproven foreign alias: %v", err)
	}
	if err := try("free.example", ""); err != nil {
		t.Errorf("free host: %v", err)
	}
}

func TestPendingClaimsRetiredOnlyOnProof(t *testing.T) {
	db := newPushTestDB(t)
	seedCapacityFixture(t, db, 50)
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'b@b.c', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 2, 'other')`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		 VALUES (2, 2, 'svc2', '10.9.9.8', 10000, 20000, 1, 1),
		        (3, 2, 'svc3', '10.9.9.7', 10000, 20000, 1, 1)`,
		`UPDATE plans SET path_routing_enabled=1`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := newMTLSCreateSvc(t, db)
	ctx := t.Context()
	create := func(client int64, path string, port int) int64 {
		t.Helper()
		id, err := svc.Create(ctx, client, CreateInput{
			ServiceID: client, UpstreamPort: port, Domain: " Shared.Example ", PathPrefix: path,
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := create(1, "api", 10001)
	if _, err := db.Exec("INSERT INTO route_upstreams (route_id, host, port) VALUES (?, 'origin.example', 10010)", first); err != nil {
		t.Fatal(err)
	}
	var nonce string
	if err := db.QueryRow("SELECT verify_token FROM routes WHERE id=?", first).Scan(&nonce); err != nil || nonce == "" {
		t.Fatalf("initial token: %v", err)
	}
	second := create(2, "/api", 10001)
	checkPending := func() {
		t.Helper()
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM routes r JOIN route_upstreams u ON u.route_id=r.id
			WHERE r.id=? AND r.verify_token=? AND r.domain_verified=0`, first, nonce).Scan(&count); err != nil || count != 1 {
			t.Fatalf("pending claim and upstream: count=%d err=%v", count, err)
		}
	}
	checkPending()
	if _, err := svc.Create(ctx, 1, CreateInput{ServiceID: 1, UpstreamPort: 10002, Domain: "shared.example", PathPrefix: "/api"}); !errors.Is(err, ErrDomainTaken) {
		t.Fatalf("same service duplicate: %v", err)
	}
	if _, err := db.Exec("UPDATE routes SET created_at='2020-01-01', verify_token='renewed' WHERE id=?", first); err != nil {
		t.Fatal(err)
	}
	nonce = "renewed"
	if _, err := svc.Create(ctx, 2, CreateInput{ServiceID: 3, UpstreamPort: 10001, Domain: "shared.example", PathPrefix: "/api"}); err != nil {
		t.Fatal(err)
	}
	checkPending()
	otherPath := create(1, "/other", 10003)
	prev := txtContains
	t.Cleanup(func() { txtContains = prev })
	txtContains = func(context.Context, string, string) bool { return true }
	// A failed promotion must roll back cleanup and allow a retry.
	if _, err := db.Exec(`CREATE TRIGGER stop_proof BEFORE UPDATE OF domain_verified ON routes
		BEGIN SELECT RAISE(ABORT, 'retry'); END`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.VerifyDomainToken(ctx, 2, second); err == nil {
		t.Fatal("expected promotion failure")
	}
	checkPending()
	if _, err := db.Exec("DROP TRIGGER stop_proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET status='disabled' WHERE id IN (?, ?)", second, otherPath); err != nil {
		t.Fatal(err)
	}
	// The other path's TXT lookup spans the winning commit.
	txtContains = func(context.Context, string, string) bool {
		txtContains = func(context.Context, string, string) bool { return true }
		if err := svc.VerifyDNS(ctx, 2, second); err != nil {
			t.Fatal(err)
		}
		return true
	}
	if _, _, err := svc.VerifyDomainToken(ctx, 1, otherPath); !errors.Is(err, ErrDomainTaken) {
		t.Fatalf("proof on another path: %v", err)
	}
	var winner, losers, children, slots int
	if err := db.QueryRow(`SELECT
		(SELECT COUNT(*) FROM routes WHERE id=? AND domain_verified=1 AND claim_scope=0),
		(SELECT COUNT(*) FROM routes WHERE domain='shared.example' AND path_prefix='/api' AND id<>?),
		(SELECT COUNT(*) FROM route_upstreams WHERE route_id=?),
		(SELECT current_routes FROM caddy_nodes WHERE id=1)`, second, second, first).Scan(&winner, &losers, &children, &slots); err != nil {
		t.Fatal(err)
	}
	if winner != 1 || losers != 0 || children != 0 || slots != 2 {
		t.Fatalf("winner=%d losers=%d children=%d slots=%d", winner, losers, children, slots)
	}
}
