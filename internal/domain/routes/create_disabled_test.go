package routes

import (
	"context"
	"testing"
	"time"
)

// A route created with Disabled must stay disabled: no advanceRoute may walk
// it to pending_dns/active and publish a host whose protection is missing.
func TestCreate_DisabledStaysDisabled(t *testing.T) {
	db := newPushTestDB(t)
	seedCapacityFixture(t, db, 10)

	routeID, err := newMTLSCreateSvc(t, db).Create(context.Background(), 0, CreateInput{
		ServiceID: 1, UpstreamPort: 10008, Domain: "held.example", Disabled: true,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	time.Sleep(300 * time.Millisecond) // give a stray advanceRoute time to run
	var status string
	if err := db.QueryRow("SELECT status FROM routes WHERE id = ?", routeID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "disabled" {
		t.Errorf("status = %q, want disabled", status)
	}
}
