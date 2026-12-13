package store

import (
	"database/sql"
	"os"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// Migration 00176 turns automatic failover on only for an install that
// already has nodes and never saved the switch.
func TestMig176FailoverKeepAutoMoveSQLite(t *testing.T) {
	raw, err := os.ReadFile("../../migrations/00176_failover_keep_auto_move.sql")
	if err != nil {
		t.Fatal(err)
	}
	up := string(raw)
	if i := strings.Index(up, "-- +goose Down"); i >= 0 {
		up = up[:i]
	}
	sqlText := TransformForSQLite(up)

	for _, tc := range []struct {
		name  string
		nodes int
		saved string // "" = never saved
		want  string // "" = no row
	}{
		{"fresh install", 0, "", ""},
		{"existing install", 2, "", "1"},
		{"saved off", 2, "0", "0"},
		{"saved on", 1, "1", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			for _, s := range []string{
				"CREATE TABLE caddy_nodes (id INTEGER PRIMARY KEY)",
				"CREATE TABLE settings (`key` TEXT PRIMARY KEY, value TEXT, is_encrypted INTEGER NOT NULL DEFAULT 0)",
			} {
				if _, err := db.Exec(s); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < tc.nodes; i++ {
				if _, err := db.Exec("INSERT INTO caddy_nodes DEFAULT VALUES"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.saved != "" {
				if _, err := db.Exec("INSERT INTO settings (`key`, value) VALUES ('failover.auto_enabled', ?)", tc.saved); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := db.Exec(sqlText); err != nil {
				t.Fatalf("migration: %v\n%s", err, sqlText)
			}
			var got string
			err = db.QueryRow("SELECT value FROM settings WHERE `key`='failover.auto_enabled'").Scan(&got)
			if err != nil && err != sql.ErrNoRows {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("failover.auto_enabled = %q, want %q", got, tc.want)
			}
		})
	}
}
