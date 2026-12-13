package handlers

import (
	"context"
	"database/sql"
	"net/http"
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

func TestBackupsSaveScheduleValidatesInterval(t *testing.T) {
	h, _ := backupEditHandlers(t)
	post := func(interval string, valid bool) {
		t.Helper()
		form := url.Values{"interval_hours": {interval}, "retention_days": {"7"}, "encrypt": {"1"}}
		res := postBackupForm(h.BackupsSaveSchedule, "/admin/backups/schedule", "", form)
		loc, err := url.Parse(res.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if res.Code != http.StatusSeeOther || loc.Path != "/admin/backups" ||
			(loc.Query().Get("flash") != "") != valid || (loc.Query().Get("err") == "") != valid {
			t.Fatalf("interval %q: status = %d, redirect = %q, want accepted = %t", interval, res.Code, loc, valid)
		}
	}
	assertInterval := func(want int) {
		t.Helper()
		if got := h.loadBackupSchedule(context.Background()).IntervalHours; got != want {
			t.Fatalf("stored interval = %d, want %d", got, want)
		}
	}

	post("2562047", true)
	assertInterval(2562047)
	for _, invalid := range []string{"2562048", "999999999999999999999", "invalid", "-1", ""} {
		post(invalid, false)
		assertInterval(2562047)
	}
	post("0", true)
	assertInterval(0)
}
