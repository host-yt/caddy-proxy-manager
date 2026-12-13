package installstate

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	_ "modernc.org/sqlite"
)

// Installer fields are data: a crafted database name must not smuggle in
// driver options (allowAllFiles lets the DB server read local files).
func TestBuildDSNKeepsFieldsAsData(t *testing.T) {
	dsn := BuildDSN(DBState{Host: "db.example", Port: 3306, Name: "hpg?allowAllFiles=true&tls=false", User: "u"}, "p@ss/w:rd")
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowAllFiles {
		t.Fatal("database name enabled allowAllFiles")
	}
	if cfg.DBName != "hpg?allowAllFiles=true&tls=false" || cfg.Passwd != "p@ss/w:rd" || cfg.Addr != "db.example:3306" {
		t.Fatalf("fields not preserved: name=%q pass=%q addr=%q", cfg.DBName, cfg.Passwd, cfg.Addr)
	}
	if !cfg.ParseTime || !cfg.MultiStatements || cfg.Params["time_zone"] != "'+00:00'" || !strings.Contains(dsn, "charset=utf8mb4") {
		t.Fatalf("session options lost: %+v", cfg)
	}
}

// A saved TLS=true must yield verified TLS (tls=true), and false none.
func TestBuildDSNHonoursSavedTLS(t *testing.T) {
	for saved, want := range map[bool]string{false: "", true: "true"} {
		cfg, err := mysql.ParseDSN(BuildDSN(DBState{Host: "db", Port: 3306, Name: "hpg", User: "u", TLS: saved}, "p"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.TLSConfig != want {
			t.Errorf("saved=%t: tls=%q, want %q", saved, cfg.TLSConfig, want)
		}
	}
}

// SQLite opens the DSN as a URI: a validated relative name with %2F or '?'
// must open that literal file, not a decoded path elsewhere.
func TestBuildSQLiteDSNOpensLiteralPath(t *testing.T) {
	dir := t.TempDir()
	name := "a%2F..%2F..%2Fx?mode=memory#.db"
	db, err := sql.Open("sqlite", BuildSQLiteDSN(filepath.Join(dir, name)))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(context.Background(), "CREATE TABLE t (x INT)"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
		t.Fatalf("literal file not created: %v", err)
	}
}
