package store

import (
	"database/sql"
	"os"
	"strings"
	"testing"
)

func TestMig183TelemetryHistorySQLite(t *testing.T) {
	raw, err := os.ReadFile("../../migrations/00183_telemetry_attribution.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, _, _ := strings.Cut(string(raw), "-- +goose Down")
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`CREATE TABLE host_access_log (uri TEXT NOT NULL)`,
		`CREATE TABLE waf_events (id INTEGER PRIMARY KEY, route_id INTEGER, ts TEXT, created_at TEXT, uri TEXT NOT NULL)`,
		`INSERT INTO host_access_log VALUES ('/auth/reset?token=dummy'), ('/search?q=1')`,
		`INSERT INTO waf_events VALUES (1, 7, '2099-01-01 00:00:00', '2025-01-01 00:00:00', '/auth/reset?token=dummy')`,
		TransformForSQLite(up),
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	var logs, events int
	if err := db.QueryRow(`SELECT
		(SELECT COUNT(*) FROM host_access_log WHERE uri IN ('/auth/reset', '/search?q=1')),
		(SELECT COUNT(*) FROM waf_events WHERE node_id IS NULL AND route_id = 7 AND ts = created_at AND uri = '/auth/reset')`).Scan(&logs, &events); err != nil {
		t.Fatal(err)
	}
	if logs != 2 || events != 1 {
		t.Fatalf("preserved logs = %d, events = %d", logs, events)
	}
}
