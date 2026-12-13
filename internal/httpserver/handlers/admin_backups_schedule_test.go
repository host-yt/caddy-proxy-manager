package handlers

import (
	"context"
	"database/sql"
	"net/url"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	_ "modernc.org/sqlite"
)

// A failing write must roll back the whole schedule, not leave it half-saved.
func TestSaveBackupScheduleAtomic(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, s := range []string{
		`CREATE TABLE settings ("key" TEXT PRIMARY KEY, value TEXT, is_encrypted INTEGER)`,
		`CREATE TRIGGER fail_enc BEFORE INSERT ON settings WHEN NEW."key"='backup.encrypt' BEGIN SELECT RAISE(ABORT, 'boom'); END`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	if err := saveBackupSchedule(ctx, db, "24", "7", "1"); err == nil {
		t.Fatal("want error from failing encrypt write")
	}
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM settings`).Scan(&n)
	if n != 0 {
		t.Fatalf("partial write persisted: %d rows", n)
	}
	if _, err := db.Exec(`DROP TRIGGER fail_enc`); err != nil {
		t.Fatal(err)
	}
	if err := saveBackupSchedule(ctx, db, "24", "7", "1"); err != nil {
		t.Fatal(err)
	}
	_ = db.QueryRow(`SELECT COUNT(*) FROM settings`).Scan(&n)
	if n != 3 {
		t.Fatalf("rows = %d, want 3", n)
	}
}

// An interval past time.Duration's range is rejected instead of stored.
func TestBackupsSaveScheduleRejectsOverflow(t *testing.T) {
	h, _ := backupEditHandlers(t)
	for _, tc := range []struct {
		value string
		want  int
	}{{"2562047", 2562047}, {"2562048", 2562047}, {"99999999999999999999", 2562047}, {"0", 0}} {
		form := url.Values{"interval_hours": {tc.value}, "retention_days": {"7"}}
		postBackupForm(h.BackupsSaveSchedule, "/admin/backups/schedule", "", form)
		if got := h.loadBackupSchedule(context.Background()).IntervalHours; got != tc.want {
			t.Errorf("interval %s: stored %d, want %d", tc.value, got, tc.want)
		}
	}
}
