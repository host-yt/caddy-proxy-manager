package handlers

import (
	"embed"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

//go:embed testdata/wizard_sqlite/*.sql
var wizardSQLiteMigrations embed.FS

func sqliteWizard(t *testing.T) *Wizard {
	t.Helper()
	t.Chdir(t.TempDir())
	oldDriver := store.Driver()
	t.Cleanup(func() { store.SetDriver(oldDriver) })

	w := newTestWizard(t)
	if err := w.State.Save(&installstate.State{Profile: "homelab"}); err != nil {
		t.Fatal(err)
	}
	w.Migrations = wizardSQLiteMigrations
	w.MigDir = "testdata/wizard_sqlite"
	t.Cleanup(func() {
		if db := w.DB(); db != nil {
			_ = db.Close()
		}
	})
	return w
}

func submitSQLitePath(w *Wizard, path string) *httptest.ResponseRecorder {
	form := url.Values{"db_driver": {"sqlite3"}, "sqlite_path": {path}}
	req := httptest.NewRequest(http.MethodPost, "/install/db", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	w.DBSubmit(rec, req)
	return rec
}

func TestWizardSQLitePathRoundTrip(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"", "data/hpg.db"},
		{"data/panel%20?name#1.db", "data/panel%20?name#1.db"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			w := sqliteWizard(t)
			if err := os.Mkdir("data", 0o700); err != nil {
				t.Fatal(err)
			}
			rec := submitSQLitePath(w, tc.input)
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("SQLite install got %d: %s", rec.Code, rec.Body.String())
			}
			if err := w.DB().Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(tc.want); err != nil {
				t.Fatalf("SQLite did not create the literal filename: %v", err)
			}
			s, err := w.State.Load()
			if err != nil || s.DB == nil || s.DB.SQLitePath != tc.want {
				t.Fatalf("unexpected saved state: %+v, %v", s, err)
			}
			if err := w.Connect(t.Context()); err != nil {
				t.Fatal(err)
			}
			var marker int
			if err := w.DB().QueryRow("SELECT id FROM wizard_marker").Scan(&marker); err != nil || marker != 1 {
				t.Fatalf("reopened database is missing the migration marker: %d, %v", marker, err)
			}
			var mode string
			if err := w.DB().QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
				t.Fatalf("journal_mode = %q, %v", mode, err)
			}
			var timeout int
			if err := w.DB().QueryRow("PRAGMA busy_timeout").Scan(&timeout); err != nil || timeout != 5000 {
				t.Fatalf("busy_timeout = %d, %v", timeout, err)
			}
		})
	}
}

func TestWizardRejectsUnsafeSQLitePaths(t *testing.T) {
	w := sqliteWizard(t)
	outside := t.TempDir()
	for _, link := range []string{"elsewhere", "linked.db", "sidecar.db-wal"} {
		target := outside
		if link != "elsewhere" {
			target = filepath.Join(outside, "missing.db")
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}

	for _, path := range []string{
		"../panel.db", filepath.Join(outside, "panel.db"),
		"elsewhere/panel.db", "linked.db", "sidecar.db", "panel\x00.db",
	} {
		t.Run(path, func(t *testing.T) {
			if err := w.State.Save(&installstate.State{Profile: "homelab"}); err != nil {
				t.Fatal(err)
			}
			rec := submitSQLitePath(w, path)
			if !strings.Contains(rec.Body.String(), "Invalid SQLite path") || w.State.Get().DB != nil || w.DB() != nil {
				t.Fatalf("installer did not reject the path before opening SQLite (status %d)", rec.Code)
			}
			if err := w.State.Save(&installstate.State{
				DBDriver: "sqlite3", DB: &installstate.DBState{SQLitePath: path},
			}); err != nil {
				t.Fatal(err)
			}
			if err := w.Connect(t.Context()); err == nil || w.DB() != nil {
				t.Fatalf("Connect did not reject the saved path: %v", err)
			}
		})
	}
}
