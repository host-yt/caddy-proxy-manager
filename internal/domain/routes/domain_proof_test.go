package routes

import (
	"context"
	"errors"
	"testing"
)

func TestCommitDomainProofRequiresCurrentClaim(t *testing.T) {
	db := newPushTestDB(t)
	seedNodeAndRoute(t, db, "http://127.0.0.1:2019", "current.example")
	if _, err := db.Exec(`UPDATE routes SET domain_verified=0, verify_token='current-token',
		status='pending_dns', last_error='ownership proof required'`); err != nil {
		t.Fatal(err)
	}
	var routeID int64
	if err := db.QueryRow("SELECT id FROM routes").Scan(&routeID); err != nil {
		t.Fatal(err)
	}

	svc := &Service{DB: db}
	ctx := context.Background()
	for _, tc := range []struct {
		name, domain, path, token string
		owner                     int64
	}{
		{"hostname", "previous.example", "", "current-token", 1},
		{"path", "current.example", "/previous", "current-token", 1},
		{"generation", "current.example", "", "previous-token", 1},
		{"owner", "current.example", "", "current-token", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := svc.commitDomainProof(ctx, routeID, tc.owner, tc.domain, tc.path, tc.token); !errors.Is(err, ErrVerificationStale) {
				t.Fatalf("commit stale proof: got %v, want ErrVerificationStale", err)
			}
			var verified int
			var status, lastError string
			if err := db.QueryRow("SELECT domain_verified, status, last_error FROM routes WHERE id=?", routeID).
				Scan(&verified, &status, &lastError); err != nil {
				t.Fatal(err)
			}
			if verified != 0 || status != "pending_dns" || lastError != "ownership proof required" {
				t.Fatalf("stale proof changed route: verified=%d status=%q last_error=%q", verified, status, lastError)
			}
		})
	}

	if err := svc.commitDomainProof(ctx, routeID, 1, "current.example", "", "current-token"); err != nil {
		t.Fatalf("commit matching proof: %v", err)
	}
	var verified int
	if err := db.QueryRow("SELECT domain_verified FROM routes WHERE id=?", routeID).Scan(&verified); err != nil || verified != 1 {
		t.Fatalf("matching proof: verified=%d, err=%v", verified, err)
	}
	if err := svc.commitDomainProof(ctx, routeID, 1, "current.example", "", "current-token"); !errors.Is(err, ErrVerificationStale) {
		t.Fatalf("commit consumed proof: got %v, want ErrVerificationStale", err)
	}
}
