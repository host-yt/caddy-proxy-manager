package routes

import (
	"context"
	"log/slog"
	"testing"
	"time"
)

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
