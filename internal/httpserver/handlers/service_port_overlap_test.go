package handlers

import (
	"context"
	"database/sql"
	"testing"
)

// Port reservations follow the backend's network identity, not its spelling.
func TestServicePortOverlap_IPIdentity(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, q := range []string{
		`CREATE TABLE services (id INTEGER PRIMARY KEY, backend_ip TEXT, allowed_port_start INT, allowed_port_end INT)`,
		`INSERT INTO services VALUES (1, '2001:0DB8:0:0:0:0:0:1', 80, 90), (2, 'origin.example', 80, 90),
			(3, '10.0.0.5', 100, 110), (4, '::ffff:10.0.0.6', 100, 110)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		backend    string
		start, end int
		exclude    int64
		want       bool
	}{
		{"2001:db8::1", 90, 100, 0, true},
		{"2001:db8::1", 91, 99, 0, false},
		{"2001:db8::1", 80, 90, 1, false},
		{"2001:db8::2", 80, 90, 0, false},
		{"::ffff:10.0.0.5", 105, 105, 0, true},
		{"10.0.0.6", 100, 100, 0, true},
		{"10.0.0.7", 100, 110, 0, false},
		{"origin.example", 80, 90, 0, true},
		{"Origin.Example", 80, 90, 0, true},
		{"other.example", 80, 90, 0, false},
	} {
		got, err := servicePortOverlap(context.Background(), db, tc.backend, tc.start, tc.end, tc.exclude)
		if err != nil || got != tc.want {
			t.Errorf("%+v: overlap = %t, err = %v", tc, got, err)
		}
	}
}
