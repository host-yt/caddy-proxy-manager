package routes

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/wafevents"
)

func TestSQLiteRouteCreationKeepsRetainedWAFHistorySeparate(t *testing.T) {
	db := newPushTestDB(t)
	seedCapacityFixture(t, db, 10)
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'b@example.com', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 2, 'second tenant')`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		  VALUES (2, 2, 'other', '10.9.9.8', 10000, 20000, 1, 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	bg, cancel := context.WithCancel(ctx)
	cancel()
	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), BgCtx: bg}
	events := wafevents.New(func() *sql.DB { return db })
	insert := func(id int64, uri string) {
		t.Helper()
		if err := events.Insert(ctx, wafevents.Event{
			RouteID: sql.NullInt64{Int64: id, Valid: true}, TS: time.Now().UTC(), URI: uri,
		}); err != nil {
			t.Fatal(err)
		}
	}
	oldID, err := svc.Create(ctx, 1, CreateInput{ServiceID: 1, Domain: "first.example", UpstreamPort: 10001})
	if err != nil {
		t.Fatal(err)
	}
	insert(oldID, "/first")
	if err := svc.Delete(ctx, 1, oldID); err != nil {
		t.Fatal(err)
	}
	newID, err := svc.Create(ctx, 2, CreateInput{ServiceID: 2, Domain: "second.example", UpstreamPort: 10001})
	if err != nil {
		t.Fatal(err)
	}
	if newID <= oldID {
		t.Fatalf("new route ID %d must be above retired ID %d", newID, oldID)
	}
	insert(newID, "/second")

	filter := wafevents.Filter{RouteID: newID}
	list, err := events.Filtered(ctx, filter)
	if err != nil || len(list) != 1 || list[0].URI != "/second" {
		t.Fatalf("filtered: %+v, %v", list, err)
	}
	if count, err := events.CountFiltered(ctx, filter); err != nil || count != 1 {
		t.Fatalf("count: %d, %v", count, err)
	}
	if recent, err := events.Recent(ctx, newID, 10); err != nil || len(recent) != 1 || recent[0].URI != "/second" {
		t.Fatalf("recent: %+v, %v", recent, err)
	}
	if count, err := events.CountFiltered(ctx, wafevents.Filter{}); err != nil || count != 2 {
		t.Fatalf("global history count: %d, %v", count, err)
	}
}
