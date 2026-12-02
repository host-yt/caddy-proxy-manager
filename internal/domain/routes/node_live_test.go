package routes

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

// Only enabled AND approved nodes are probed: an enabled-but-unapproved row
// (however it got enabled) is never contacted.
func TestHealthProbeSkipsUnapprovedNodes(t *testing.T) {
	db := newPushTestDB(t)
	for _, q := range []string{
		`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'single')`,
		// Port 1 refuses at once, so a probed node turns 'down'; skipped stays 'unknown'.
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, is_enabled, approved_at, health_status) VALUES
		   (1, 'live', 'http://127.0.0.1:1', 1, 1, CURRENT_TIMESTAMP, 'unknown'),
		   (2, 'unapproved', 'http://127.0.0.1:1', 1, 1, NULL, 'unknown'),
		   (3, 'disabled', 'http://127.0.0.1:1', 1, 0, CURRENT_TIMESTAMP, 'unknown')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.HealthProbe(ctx)

	for id, want := range map[int]string{1: "down", 2: "unknown", 3: "unknown"} {
		var got string
		if err := db.QueryRow("SELECT health_status FROM caddy_nodes WHERE id = ?", id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("node %d health_status = %q, want %q", id, got, want)
		}
	}
}
