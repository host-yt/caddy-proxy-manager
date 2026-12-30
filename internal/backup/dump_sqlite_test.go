package backup

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	_ "modernc.org/sqlite"
)

// Round-trip: dump a SQLite database and restore it into a fresh file via
// SplitSQLStatements - the same path the restore drill takes. Values are
// chosen to break naive quoting: embedded quotes, raw newlines, semicolons
// (which also stress the splitter), NULLs and blobs.
func TestSQLiteDumpRestoreRoundTrip(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	ctx := context.Background()
	dir := t.TempDir()

	src, err := sql.Open("sqlite", filepath.Join(dir, "src.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	for _, stmt := range []string{
		"CREATE TABLE services (id INTEGER PRIMARY KEY AUTOINCREMENT)",
		"INSERT INTO services VALUES (1),(2)",
		"DELETE FROM services WHERE id=2",
		"CREATE TABLE routes (service_id INTEGER, claim_scope INTEGER AS (service_id), domain TEXT)",
		"INSERT INTO routes (service_id, domain) VALUES (7, 'claim.example')",
		"CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT, data BLOB, score REAL)",
		"CREATE INDEX idx_notes_score ON notes(score)",
		`INSERT INTO notes VALUES (1, 'it''s a test; with -- tricks' || char(10) || 'second line', X'00ff10', 3.5)`,
		"INSERT INTO notes VALUES (2, NULL, NULL, NULL)",
	} {
		if _, err := src.Exec(stmt); err != nil {
			t.Fatalf("seed %q: %v", stmt, err)
		}
	}

	var dump bytes.Buffer
	if err := DumpDatabase(ctx, src, &dump); err != nil {
		t.Fatalf("dump: %v", err)
	}

	dst, err := sql.Open("sqlite", filepath.Join(dir, "dst.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	for _, stmt := range SplitSQLStatements(dump.String()) {
		if _, err := dst.Exec(stmt); err != nil {
			t.Fatalf("restore stmt failed:\n%s\nerr: %v", stmt, err)
		}
	}

	if _, err := dst.Exec("INSERT INTO services DEFAULT VALUES"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := dst.QueryRow("SELECT MAX(id) FROM services").Scan(&n); err != nil || n != 3 {
		t.Fatalf("restored service id=%d err=%v", n, err)
	}
	if err := dst.QueryRow("SELECT claim_scope FROM routes WHERE domain='claim.example'").Scan(&n); err != nil || n != 7 {
		t.Fatalf("restored claim scope = %d, err = %v", n, err)
	}
	if err := dst.QueryRow("SELECT COUNT(*) FROM notes").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("restored %d rows, want 2", n)
	}
	var body string
	var blob []byte
	if err := dst.QueryRow("SELECT body, data FROM notes WHERE id=1").Scan(&body, &blob); err != nil {
		t.Fatal(err)
	}
	want := "it's a test; with -- tricks\nsecond line"
	if body != want {
		t.Errorf("body = %q, want %q", body, want)
	}
	if len(blob) != 3 || blob[0] != 0x00 || blob[1] != 0xff || blob[2] != 0x10 {
		t.Errorf("blob = %x, want 00ff10", blob)
	}
	var idx int
	dst.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_notes_score'").Scan(&idx)
	if idx != 1 {
		t.Error("secondary index was not restored")
	}
}

func TestMySQLInsertByteLimit(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE payload (body TEXT)"); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if _, err := db.Exec("INSERT INTO payload VALUES (?)", strings.Repeat("'", maxInsertBytes/5)); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := dumpRows(t.Context(), db, "payload", &out, 2*maxInsertBytes); err != nil {
		t.Fatal(err)
	}
	stmts := strings.Split(strings.TrimSuffix(out.String(), ";\n"), ";\n")
	if len(stmts) != 3 || strings.Count(out.String(), "('") != 5 {
		t.Fatalf("unexpected batching: %d statements", len(stmts))
	}
	for _, stmt := range stmts {
		if len(stmt)+2 > maxInsertBytes || !strings.HasPrefix(stmt, "INSERT INTO `payload`") {
			t.Fatalf("invalid INSERT of %d bytes", len(stmt))
		}
	}
	if _, err := db.Exec("INSERT INTO payload VALUES (?)", strings.Repeat("x", maxInsertBytes)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO payload VALUES ('tail')"); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := dumpRows(t.Context(), db, "payload", &out, 2*maxInsertBytes); err != nil {
		t.Fatal(err)
	}
	stmts = strings.Split(strings.TrimSuffix(out.String(), ";\n"), ";\n")
	if len(stmts) != 5 || len(stmts[3]) <= maxInsertBytes || strings.Count(stmts[3], "('") != 1 || !strings.Contains(stmts[4], "tail") {
		t.Fatalf("large row was not isolated: %d statements", len(stmts))
	}
	if err := dumpRows(t.Context(), db, "payload", &out, maxInsertBytes); err == nil {
		t.Fatal("single row exceeding the packet limit accepted")
	}
}
