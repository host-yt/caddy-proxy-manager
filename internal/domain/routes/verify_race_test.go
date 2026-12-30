package routes

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestScopedUpdateLocksClientBeforeServiceMySQL(t *testing.T) {
	db := openTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	prev := store.Driver()
	store.SetDriver("mysql")
	t.Cleanup(func() { store.SetDriver(prev) })
	ctx := context.Background()
	node, _, cleanup := insertTestNodes(t, db, ctx)
	t.Cleanup(cleanup)
	tag := fmt.Sprintf("lock%d.example", time.Now().UnixNano())
	res, err := db.Exec("INSERT INTO users (email, password_hash, role) VALUES (?, 'x', 'client')", "test@"+tag)
	if err != nil {
		t.Fatal(err)
	}
	user, _ := res.LastInsertId()
	t.Cleanup(func() { _, _ = db.Exec("DELETE FROM users WHERE id=?", user) })
	res, err = db.Exec("INSERT INTO clients (user_id) VALUES (?)", user)
	if err != nil {
		t.Fatal(err)
	}
	client, _ := res.LastInsertId()
	t.Cleanup(func() { _, _ = db.Exec("DELETE FROM clients WHERE id=?", client) })
	route := insertOrderRoute(t, db, ctx, node, tag, "", "", false)
	var service int64
	if err := db.QueryRow("SELECT service_id FROM routes WHERE id=?", route).Scan(&service); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE services SET client_id=? WHERE id=?", client, service); err != nil {
		t.Fatal(err)
	}
	blocker, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackRouteWrite(blocker)
	if _, _, err := LockServicePortRange(ctx, blocker, service); err != nil {
		t.Fatal(err)
	}
	// While the update waits for the service, it must already hold the client.
	wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	done := make(chan error, 1)
	go func() {
		_, err := (&Service{DB: db}).UpdateRoute(wait, client, route, UpdateInput{})
		done <- err
	}()
	defer func() {
		cancel()
		if err := <-done; err == nil {
			t.Error("update bypassed the service lock")
		}
	}()
	for wait.Err() == nil {
		probe, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		var id int64
		err = probe.QueryRow("SELECT id FROM clients WHERE id=? FOR UPDATE NOWAIT", client).Scan(&id)
		rollbackRouteWrite(probe)
		var lockErr *mysql.MySQLError
		if errors.As(err, &lockErr) && (lockErr.Number == 1205 || lockErr.Number == 3572) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("scoped update waited on the service without locking the client")
}

func TestAdminVerifyDisabledDraft(t *testing.T) {
	db := lifecycleDB(t)
	token, err := NewVerifyToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET domain_verified=0, verify_token=? WHERE id=11", token); err != nil {
		t.Fatal(err)
	}
	prev := txtContains
	t.Cleanup(func() { txtContains = prev })
	txtContains = func(_ context.Context, name, value string) bool {
		return name == "_hpg-verify.offbyhand.example" && value == token
	}
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	if fresh, err := svc.VerifyDNSWithResult(t.Context(), 0, 11); err != nil || !fresh {
		t.Fatalf("first proof: fresh=%v err=%v", fresh, err)
	}
	if fresh, err := svc.VerifyDNSWithResult(t.Context(), 0, 11); err != nil || fresh {
		t.Fatalf("retry: fresh=%v err=%v", fresh, err)
	}
	var verified bool
	if err := db.QueryRow("SELECT domain_verified FROM routes WHERE id=11 AND status='disabled'").Scan(&verified); err != nil || !verified {
		t.Fatalf("expected a verified draft still awaiting explicit enable: verified=%v err=%v", verified, err)
	}
}

// A TXT proof for the original hostname must not verify the hostname a
// concurrent owner edit swapped in while the lookup was in flight.
func TestVerifyDomainTokenRejectsStaleProof(t *testing.T) {
	db := lifecycleDB(t)
	if _, err := db.Exec(`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, upstream_scheme,
		   ssl_enabled, status, kind, domain_verified, verify_token)
		   VALUES (13, 1, 1, 'mine.example', 10004, 'http', 1, 'pending_dns', 'proxy', 0, 'tok-old')`); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	prev := txtContains
	t.Cleanup(func() { txtContains = prev })
	txtContains = func(context.Context, string, string) bool {
		// The edit lands while the proof for mine.example is being checked.
		if _, err := db.Exec(`UPDATE routes SET domain='victim.example', verify_token='tok-new',
			   domain_verified=0, status='pending_dns' WHERE id=13`); err != nil {
			t.Error(err)
		}
		return true
	}
	if _, _, err := svc.VerifyDomainToken(ctx, 1, 13); err != ErrVerifyTokenMissing {
		t.Errorf("err = %v, want ErrVerifyTokenMissing", err)
	}
	var verified int
	if err := db.QueryRow("SELECT domain_verified FROM routes WHERE id = 13").Scan(&verified); err != nil || verified != 0 {
		t.Fatalf("replacement hostname verified = %d (err %v), want 0", verified, err)
	}

	// The same proof without a racing edit still verifies.
	txtContains = func(context.Context, string, string) bool { return true }
	if _, _, err := svc.VerifyDomainToken(ctx, 1, 13); err != nil {
		t.Fatalf("fresh proof: %v", err)
	}
	if err := db.QueryRow("SELECT domain_verified FROM routes WHERE id = 13").Scan(&verified); err != nil || verified != 1 {
		t.Fatalf("domain_verified = %d (err %v), want 1", verified, err)
	}

	// A concurrent check that committed the same proof first is not a
	// missing record.
	if _, err := db.Exec(`UPDATE routes SET domain_verified=0 WHERE id=13`); err != nil {
		t.Fatal(err)
	}
	txtContains = func(context.Context, string, string) bool {
		if _, err := db.Exec(`UPDATE routes SET domain_verified=1 WHERE id=13`); err != nil {
			t.Error(err)
		}
		return true
	}
	if _, _, err := svc.VerifyDomainToken(ctx, 1, 13); err != ErrAlreadyVerified {
		t.Errorf("concurrent proof: err = %v, want ErrAlreadyVerified", err)
	}
}

func TestVerifyDomainTokenRetiresOnlyExactPathMySQL(t *testing.T) {
	db := openTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	// The fixture helpers reuse this context during cleanup.
	ctx := context.Background()
	nodeID, _, cleanup := insertTestNodes(t, db, ctx)
	t.Cleanup(cleanup)
	domain := fmt.Sprintf("claim-%d.example", time.Now().UnixNano())
	pending := func(path string) int64 {
		t.Helper()
		id := insertOrderRoute(t, db, ctx, nodeID, domain, "", path, false)
		if _, err := db.ExecContext(ctx, `UPDATE routes SET domain_verified=0, verify_token='pending', status='disabled' WHERE id=?`, id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	accented := pending("/café")
	exact := pending("/cafe")
	winner := pending("/café")
	if _, err := db.ExecContext(ctx, `INSERT INTO route_upstreams (route_id, host, port) VALUES (?, 'origin.example', 8081)`, accented); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// insertOrderRoute disables foreign key cascades during cleanup.
		_, _ = db.ExecContext(ctx, "DELETE FROM route_upstreams WHERE route_id=?", accented)
	})

	svc := &Service{DB: db, Logger: slog.Default(), BgCtx: cancelledCtx()}
	prev := txtContains
	t.Cleanup(func() { txtContains = prev })
	// The winner moves to a collation-equivalent path during the lookup.
	txtContains = func(context.Context, string, string) bool {
		if _, err := db.ExecContext(ctx, "UPDATE routes SET path_prefix='/cafe' WHERE id=?", winner); err != nil {
			t.Fatal(err)
		}
		return true
	}
	if _, _, err := svc.VerifyDomainToken(ctx, 0, winner); err != ErrVerifyTokenMissing {
		t.Fatalf("stale path proof: %v", err)
	}
	txtContains = func(context.Context, string, string) bool { return true }
	if _, _, err := svc.VerifyDomainToken(ctx, 0, winner); err != nil {
		t.Fatal(err)
	}
	var verified, remaining, preserved int
	if err := db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM routes WHERE id=? AND domain_verified=1),
		(SELECT COUNT(*) FROM routes WHERE id=?),
		(SELECT COUNT(*) FROM routes r JOIN route_upstreams u ON u.route_id=r.id
		 WHERE r.id=? AND r.domain_verified=0 AND r.verify_token='pending' AND u.host='origin.example')`,
		winner, exact, accented).Scan(&verified, &remaining, &preserved); err != nil {
		t.Fatal(err)
	}
	if verified != 1 || remaining != 0 || preserved != 1 {
		t.Fatalf("verified=%d remaining exact matches=%d preserved accented claims=%d", verified, remaining, preserved)
	}
}

func TestVerifyDomainTokenIssuesMissingChallengeOnce(t *testing.T) {
	db := lifecycleDB(t)
	if _, err := db.Exec("UPDATE routes SET domain_verified=0, verify_token='' WHERE id=12"); err != nil {
		t.Fatal(err)
	}
	svc := newMTLSCreateSvc(t, db)
	prev := txtContains
	t.Cleanup(func() { txtContains = prev })
	txtContains = func(context.Context, string, string) bool { return false }
	if _, _, err := svc.VerifyDomainToken(t.Context(), 2, 12); err != ErrServiceNotYours {
		t.Fatalf("foreign request: %v", err)
	}
	token, name, err := svc.VerifyDomainToken(t.Context(), 1, 12)
	if err != ErrVerifyTokenMissing || len(token) != 32 || name != "_hpg-verify.waiting.example" {
		t.Fatalf("missing challenge: name=%q length=%d err=%v", name, len(token), err)
	}
	if again, _, err := svc.VerifyDomainToken(t.Context(), 1, 12); err != ErrVerifyTokenMissing || again != token {
		t.Fatalf("challenge changed on retry: %v", err)
	}
}

func TestAliasProofRechecksOwnershipAfterDNS(t *testing.T) {
	for _, tc := range []struct {
		name, domain, alias string
	}{
		{"primary wins", "race.example", ""},
		{"proven alias wins", "other.example", "race.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := lifecycleDB(t)
			if _, err := db.Exec(`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
				VALUES (2, 2, 'other', '10.0.0.8', 10000, 20000, 1, 1)`); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, status,
				domain_verified, verify_token, aliases, aliases_verified)
				VALUES (20, 2, 1, ?, 10001, 'disabled', 0, 'other', ?, ?)`, tc.domain, tc.alias, tc.alias); err != nil {
				t.Fatal(err)
			}
			const aliases = "race.example,free.example"
			if _, err := db.Exec("UPDATE routes SET aliases=?, verify_token='mine' WHERE id=10", aliases); err != nil {
				t.Fatal(err)
			}
			svc := &Service{DB: db, Logger: slog.Default(), PushDebounceMs: 3_600_000}
			oldTXT, oldAlias := txtContains, aliasTXTContains
			t.Cleanup(func() { txtContains, aliasTXTContains = oldTXT, oldAlias })
			txtContains = func(context.Context, string, string) bool { return true }
			aliasTXTContains = func(ctx context.Context, name, _ string) bool {
				if name == "_hpg-verify.race.example" {
					// The other primary commits while this alias lookup is in flight.
					if _, _, err := svc.VerifyDomainToken(ctx, 2, 20); err != nil {
						t.Fatal(err)
					}
				}
				return true
			}
			svc.verifyAliases(t.Context(), 10, aliases, "mine")
			var got string
			if err := db.QueryRow("SELECT aliases_verified FROM routes WHERE id=10").Scan(&got); err != nil || got != "free.example" {
				t.Fatalf("verified aliases=%q err=%v", got, err)
			}
		})
	}
}

func TestAliasProofRejectsRotatedToken(t *testing.T) {
	db := lifecycleDB(t)
	if _, err := db.Exec("UPDATE routes SET aliases='alias.example', verify_token='old' WHERE id=10"); err != nil {
		t.Fatal(err)
	}
	prev := aliasTXTContains
	t.Cleanup(func() { aliasTXTContains = prev })
	aliasTXTContains = func(context.Context, string, string) bool {
		if _, err := db.Exec("UPDATE routes SET verify_token='new' WHERE id=10"); err != nil {
			t.Fatal(err)
		}
		return true
	}
	svc := newMTLSCreateSvc(t, db)
	svc.verifyAliases(t.Context(), 10, "alias.example", "old")
	var got string
	if err := db.QueryRow("SELECT COALESCE(aliases_verified,'') FROM routes WHERE id=10").Scan(&got); err != nil || got != "" {
		t.Fatalf("stale token proved %q err=%v", got, err)
	}
}

// An alias has no routes.domain row to lock. A primary claimant must still
// wait for the alias transaction, including across connections and paths.
func TestClaimLocksSerializeAliasAndPrimaryMySQL(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()
	ctx := t.Context()
	aliasTx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = aliasTx.Rollback() }()
	if err := CheckRouteClaim(ctx, aliasTx, 1, 0, "source-lock.example", "", "Alias-Lock.Example"); err != nil {
		t.Fatal(err)
	}
	primaryTx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = primaryTx.Rollback() }()
	wait, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := CheckRouteClaim(wait, primaryTx, 2, 0, "alias-lock.example", "/api"); err == nil || wait.Err() != context.DeadlineExceeded {
		t.Fatalf("primary did not wait for alias lock: %v", err)
	}
}
