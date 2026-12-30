package routes

import (
	"context"
	"io"
	"log/slog"
	"testing"
)

// TestCreate_ReusedRouteIDDropsRetiredWAFRows: SQLite hands a deleted route's
// ID to the next route. Its WAF history and route-scoped suppressions must not
// carry over to the new route (and its possibly different owner).
func TestCreate_ReusedRouteIDDropsRetiredWAFRows(t *testing.T) {
	db := newPushTestDB(t)
	seedCapacityFixture(t, db, 10)
	ctx := context.Background()
	bg, cancel := context.WithCancel(ctx)
	cancel()
	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), BgCtx: bg}
	create := func(domain string) int64 {
		t.Helper()
		id, err := svc.Create(ctx, 0, CreateInput{ServiceID: 1, UpstreamPort: 10001, Domain: domain})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	oldID := create("old.example")
	for _, q := range []string{
		`INSERT INTO waf_events (route_id, ts, severity, rule_id, action, host, uri)
		   VALUES (?, CURRENT_TIMESTAMP, 'critical', '942100', 'blocked', 'old.example', '/x')`,
		`INSERT INTO waf_rule_suppressions (rule_id, route_id, created_by) VALUES ('942100', ?, 1)`,
	} {
		if _, err := db.Exec(q, oldID); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Delete(ctx, 0, oldID); err != nil {
		t.Fatal(err)
	}
	newID := create("new.example")
	if newID != oldID {
		t.Skipf("route ID not reused (%d -> %d); nothing to check on this driver", oldID, newID)
	}

	var events, sups, kept int
	_ = db.QueryRow(`SELECT COUNT(*) FROM waf_events WHERE route_id = ?`, newID).Scan(&events)
	_ = db.QueryRow(`SELECT COUNT(*) FROM waf_rule_suppressions WHERE route_id = ?`, newID).Scan(&sups)
	_ = db.QueryRow(`SELECT COUNT(*) FROM waf_events`).Scan(&kept)
	if events != 0 || sups != 0 {
		t.Errorf("new route %d inherited %d waf events and %d suppressions; want 0", newID, events, sups)
	}
	if kept != 1 {
		t.Errorf("retired history rows = %d; want 1 (detached, not deleted)", kept)
	}
}
