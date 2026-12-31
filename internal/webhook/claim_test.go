package webhook

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	_ "modernc.org/sqlite"
)

// A due delivery can be claimed exactly once until its lease expires.
func TestClaimIsExclusive(t *testing.T) {
	dsn := os.Getenv("TEST_DB_DSN")
	if dsn == "" {
		t.Skip("TEST_DB_DSN not set")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	res, err := db.ExecContext(ctx,
		`INSERT INTO webhook_endpoints (name, url, events) VALUES (?, 'https://example.com/h', '*')`,
		fmt.Sprintf("claim-test-%d", time.Now().UnixNano()))
	if err != nil {
		t.Skipf("schema not migrated: %v", err)
	}
	epID, _ := res.LastInsertId()
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, "DELETE FROM webhook_endpoints WHERE id = ?", epID) })
	res, err = db.ExecContext(ctx,
		`INSERT INTO webhook_deliveries (endpoint_id, event_type, payload, status, next_retry_at)
		 VALUES (?, 'x', '{}', 'pending', NOW())`, epID)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()

	s := &Service{DB: func() *sql.DB { return db }}
	if !s.claim(ctx, db, id, 0) {
		t.Fatal("first claim failed")
	}
	if s.claim(ctx, db, id, 0) {
		t.Fatal("second claim succeeded while leased")
	}
}

func TestEndpointLookupFailureRetriesWithFreshAttemptCount(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	// Missing table simulates a query failure, distinct from an absent row.
	exec(`CREATE TABLE webhook_deliveries (id INTEGER PRIMARY KEY, status TEXT,
		attempts INTEGER, next_retry_at TEXT, last_error TEXT, http_code INTEGER)`)
	exec(`INSERT INTO webhook_deliveries (id,status,attempts) VALUES (1,'pending',0)`)
	s := &Service{DB: func() *sql.DB { return db }}
	ctx := context.Background()
	for i, delay := range []int{60, 300, 1500} {
		if i > 0 && s.claim(ctx, db, 1, i-1) {
			t.Fatal("stale dispatch claimed a later retry")
		}
		if !s.claim(ctx, db, 1, i) {
			t.Fatalf("claim %d failed", i)
		}
		s.attempt(ctx, 1, 1, "{}", i)
		var remaining int
		err := db.QueryRow(`SELECT unixepoch(next_retry_at)-unixepoch('now')
			FROM webhook_deliveries WHERE status='pending' AND attempts=?`, i+1).Scan(&remaining)
		if err != nil || remaining > delay || remaining < delay-5 {
			t.Fatalf("retry %d: delay = %d, want %d, err = %v", i, remaining, delay, err)
		}
		exec(`UPDATE webhook_deliveries SET next_retry_at=NULL`)
	}
	s.attempt(ctx, 1, 1, "{}", 3)
	var status string
	if err := db.QueryRow("SELECT status FROM webhook_deliveries WHERE attempts=4").Scan(&status); err != nil || status != "failed" {
		t.Fatalf("fourth attempt: status = %q, err = %v", status, err)
	}
}
