package installstate

import (
	"context"
	"database/sql"
	"errors"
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

// SQLite opens the DSN as a URI, so '%', '?' and '#' would select a different
// file than the validated path. New paths with them are refused; the DSN
// itself is never rewritten, so an existing install keeps its database file.
func TestBuildSQLiteDSNRefusesURISyntax(t *testing.T) {
	for _, p := range []string{"a%2F..%2Fx.db", "hpg.db?mode=memory", "hpg#.db"} {
		if err := CheckSQLitePath(p); err == nil {
			t.Errorf("%q: want error", p)
		}
	}
	if got, want := BuildSQLiteDSN("data/panel%20db.db"), "file:data/panel%20db.db?"; !strings.HasPrefix(got, want) {
		t.Errorf("saved path rewritten: %q, want prefix %q", got, want)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "hpg.db")
	if err := CheckSQLitePath(path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", BuildSQLiteDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(context.Background(), "CREATE TABLE t (x INT)"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file not created at the given path: %v", err)
	}
}

// A plaintext connection to a non-local DB host is refused unless DB_TLS
// switches it to TLS or DB_ALLOW_PLAINTEXT accepts it.
func TestApplyDBTLSPolicy(t *testing.T) {
	for _, h := range []string{"mariadb", "localhost", "127.0.0.2", "::1", "[::1]", "/run/mysqld/mysqld.sock", "db."} {
		if _, err := applyDBTLSPolicy(DBState{Host: h}, false, false); err != nil {
			t.Errorf("local host %q refused: %v", h, err)
		}
	}
	for _, h := range []string{"db.example.com", "10.0.0.5", "172.18.0.2", "2001:db8::1", "[2001:db8::1]"} {
		if _, err := applyDBTLSPolicy(DBState{Host: h}, false, false); !errors.Is(err, ErrPlaintextRemoteDB) {
			t.Errorf("remote host %q: err = %v, want ErrPlaintextRemoteDB", h, err)
		}
		if st, err := applyDBTLSPolicy(DBState{Host: h}, true, false); err != nil || !st.TLS {
			t.Errorf("remote host %q with DB_TLS: tls=%v err=%v", h, st.TLS, err)
		}
		if st, err := applyDBTLSPolicy(DBState{Host: h}, false, true); err != nil || st.TLS {
			t.Errorf("remote host %q with opt-out: tls=%v err=%v", h, st.TLS, err)
		}
		if _, err := applyDBTLSPolicy(DBState{Host: h, TLS: true}, false, false); err != nil {
			t.Errorf("remote host %q saved with TLS refused: %v", h, err)
		}
	}
}
