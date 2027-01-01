package main

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

const recoverEmail = "admin@example.test"

// recoverInstall writes the state a finished wizard leaves behind. The
// environment points elsewhere, as it does after a wizard-only setup.
func recoverInstall(t *testing.T, installed bool) (string, *sql.DB) {
	t.Helper()
	prev := store.Driver()
	t.Cleanup(func() { store.SetDriver(prev) })
	secret := strings.Repeat("x", 32)
	t.Setenv("APP_SECRET", secret)
	t.Setenv("APP_URL", "not a url")
	t.Setenv("DB_DRIVER", "mysql")
	t.Setenv("DB_HOST", "unused.invalid")
	t.Setenv("AUDIT_SIEM_WEBHOOK", "")
	t.Setenv("HPG_SLAVE", "")
	dir := t.TempDir()
	state, err := installstate.New(dir, secret)
	if err != nil {
		t.Fatal(err)
	}
	path := sqlitetest.MigratedCopy(t, "panel.db")
	if err := state.Save(&installstate.State{Installed: installed, DBDriver: "sqlite3", DB: &installstate.DBState{SQLitePath: path}}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", installstate.BuildSQLiteDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		"INSERT INTO users (id, email, password_hash, role, is_active, totp_enabled) VALUES (1, '" + recoverEmail + "', 'old', 'super_admin', 1, 1)",
		"INSERT INTO users (id, email, password_hash, role, is_active) VALUES (2, 'off@example.test', 'old', 'admin', 0)",
		"INSERT INTO users (id, email, password_hash, role, is_active) VALUES (3, 'client@example.test', 'old', 'client', 1)",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return dir, db
}

func recoverRun(dir, stdin string, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = runRecoverAdmin(args, strings.NewReader(stdin), &out, &errOut, dir)
	return code, out.String(), errOut.String()
}

func recoverHash(t *testing.T, db *sql.DB, id int) string {
	t.Helper()
	var hash string
	if err := db.QueryRow("SELECT password_hash FROM users WHERE id = ?", id).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestRecoverAdminUsesSavedState(t *testing.T) {
	dir, db := recoverInstall(t, true)
	code, out, errOut := recoverRun(dir, "", "--list")
	if code != 0 || !strings.Contains(out, recoverEmail) || !strings.Contains(out, "off@example.test") ||
		strings.Contains(out, "client@example.test") || strings.Contains(out, "old") {
		t.Fatalf("list: code=%d out=%s err=%s", code, out, errOut)
	}
	const pass = "zażółć gęślą jaźń"
	code, out, errOut = recoverRun(dir, pass+"\r\n", "--email", recoverEmail, "--password-stdin", "--yes")
	if code != 0 || out != "" || strings.Contains(errOut, pass) {
		t.Fatalf("recover: code=%d out=%q err=%s", code, out, errOut)
	}
	if err := auth.VerifyPassword(recoverHash(t, db, 1), pass); err != nil {
		t.Fatalf("password not stored: %v", err)
	}
	code, out, _ = recoverRun(dir, "", "--email", "off@example.test", "--activate", "--yes")
	if code != 0 || out == "" {
		t.Fatalf("activate: code=%d", code)
	}
}

func TestRecoverAdminStdoutOnlyPassword(t *testing.T) {
	dir, db := recoverInstall(t, true)
	// An unusable webhook must not block recovery or reach the output.
	t.Setenv("AUDIT_SIEM_WEBHOOK", "http://127.0.0.1/hook-token")
	seen := map[string]bool{}
	for _, lang := range []string{"en", "pl"} {
		code, out, errOut := recoverRun(dir, strings.ToUpper(recoverEmail)+"\n", "--email", recoverEmail, "--lang", lang)
		pass := strings.TrimSuffix(out, "\n")
		if code != 0 || len(pass) < 26 || strings.ContainsAny(pass, " \n") || seen[pass] {
			t.Fatalf("code=%d unexpected stdout of %d bytes, stderr=%s", code, len(out), errOut)
		}
		seen[pass] = true
		if strings.Contains(errOut, pass) || strings.Contains(errOut, "hook-token") || !strings.Contains(errOut, "AUDIT_SIEM_WEBHOOK") {
			t.Fatalf("stderr: %s", errOut)
		}
		if err := auth.VerifyPassword(recoverHash(t, db, 1), pass); err != nil {
			t.Fatalf("printed password does not sign in: %v", err)
		}
		var leaked int
		if err := db.QueryRow("SELECT COUNT(*) FROM audit_log WHERE meta LIKE ?", "%"+pass+"%").Scan(&leaked); err != nil || leaked != 0 {
			t.Fatalf("password in audit: %d %v", leaked, err)
		}
	}
}

func TestRecoverAdminRefusals(t *testing.T) {
	dir, db := recoverInstall(t, true)
	const secretArg = "hunter2hunter2"
	for _, tc := range []struct {
		name, stdin string
		args        []string
		code        int
		want        string
	}{
		{"no mode", "", nil, exitUsage, "--list or --email"},
		{"both modes", "", []string{"--list", "--email", recoverEmail}, exitUsage, "--list or --email"},
		{"positional", "", []string{"--email", recoverEmail, "--yes", secretArg}, exitUsage, "Unexpected argument"},
		{"password flag", "", []string{"--email", recoverEmail, "--password=" + secretArg}, exitUsage, "Invalid option"},
		{"value on stdin flag", "", []string{"--email", recoverEmail, "--password-stdin=" + secretArg}, exitUsage, "Invalid option"},
		{"language", "", []string{"--list", "--lang", "de"}, exitUsage, "Unsupported language"},
		{"stdin without yes", secretArg, []string{"--email", recoverEmail, "--password-stdin"}, exitUsage, "needs --yes"},
		{"short", "elevenbytes\n", []string{"--email", recoverEmail, "--password-stdin", "--yes"}, exitFailed, "at least 12"},
		{"common", "password1234\n", []string{"--email", recoverEmail, "--password-stdin", "--yes"}, exitFailed, "too common"},
		{"two lines", secretArg + "\nmore\n", []string{"--email", recoverEmail, "--password-stdin", "--yes"}, exitFailed, "single line"},
		{"too long", strings.Repeat("a", 5000), []string{"--email", recoverEmail, "--password-stdin", "--yes"}, exitFailed, "single line"},
		{"closed stdin", "", []string{"--email", recoverEmail}, exitFailed, "does not match"},
		{"wrong confirmation", "yes\n", []string{"--email", recoverEmail}, exitFailed, "does not match"},
		{"client", "", []string{"--email", "client@example.test", "--yes"}, exitFailed, "No admin or super_admin"},
		{"inactive", "", []string{"--email", "off@example.test", "--yes"}, exitFailed, "--activate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := recoverRun(dir, tc.stdin, tc.args...)
			if code != tc.code || out != "" || !strings.Contains(errOut, tc.want) || strings.Contains(errOut, secretArg) {
				t.Fatalf("code=%d out=%q err=%s", code, out, errOut)
			}
		})
	}
	for id := 1; id <= 3; id++ {
		if got := recoverHash(t, db, id); got != "old" {
			t.Fatalf("user %d changed", id)
		}
	}
}

func TestRecoverAdminNeedsInstalledPanel(t *testing.T) {
	dir, _ := recoverInstall(t, false)
	if code, _, errOut := recoverRun(dir, "", "--list"); code != exitFailed || !strings.Contains(errOut, "not installed") {
		t.Fatalf("unfinished wizard: code=%d err=%s", code, errOut)
	}
	missing := filepath.Join(t.TempDir(), "none")
	if code, _, errOut := recoverRun(missing, "", "--list"); code != exitFailed || !strings.Contains(errOut, "not installed") {
		t.Fatalf("missing state: code=%d err=%s", code, errOut)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state directory created: %v", err)
	}

	state, err := installstate.New(dir, os.Getenv("APP_SECRET"))
	if err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(t.TempDir(), "gone.db")
	if err := state.Save(&installstate.State{Installed: true, DBDriver: "sqlite3", DB: &installstate.DBState{SQLitePath: gone}}); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := recoverRun(dir, "", "--list"); code != exitFailed || !strings.Contains(errOut, "gone.db") {
		t.Fatalf("missing database: code=%d err=%s", code, errOut)
	}
	if _, err := os.Stat(gone); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty database created: %v", err)
	}
	t.Setenv("APP_SECRET", "")
	if code, _, errOut := recoverRun(dir, "", "--list"); code != exitFailed || !strings.Contains(errOut, "APP_SECRET") {
		t.Fatalf("missing secret: code=%d err=%s", code, errOut)
	}
}
