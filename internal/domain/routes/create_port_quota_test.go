package routes

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// The service range (10000-20000) is far wider than the plan's max_ports, so
// only the port quota stops the third dialing route. Redirects use no port.
func TestCreate_EnforcesPlanMaxPorts(t *testing.T) {
	db := newPushTestDB(t)
	seedCapacityFixture(t, db, 50)
	if _, err := db.Exec(`UPDATE plans SET max_ports = 2`); err != nil {
		t.Fatal(err)
	}
	svc := newMTLSCreateSvc(t, db)
	create := func(i int, in CreateInput) error {
		in.ServiceID = 1
		in.Domain = fmt.Sprintf("p%d.example", i)
		_, err := svc.Create(context.Background(), 0, in)
		return err
	}
	for i, port := range []int{10001, 10002} {
		if err := create(i, CreateInput{UpstreamPort: port}); err != nil {
			t.Fatalf("route %d: %v", i, err)
		}
	}
	if err := create(3, CreateInput{UpstreamPort: 10003}); !errors.Is(err, ErrMaxPorts) {
		t.Fatalf("third port: err = %v, want ErrMaxPorts", err)
	}
	if err := create(4, CreateInput{Kind: "redirect", RedirectURL: "https://example.com/", RedirectCode: 301}); err != nil {
		t.Errorf("redirect needs no port: %v", err)
	}
}
