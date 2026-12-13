package installstate

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// BuildDSN constructs a go-sql-driver/mysql DSN from a DBState plus a
// plaintext password (caller decrypts the cipher).
func BuildDSN(db DBState, password string) string {
	tls := ""
	if db.TLS {
		tls = "&tls=true"
	}
	// time_zone='+00:00' pins the session to UTC so UNIX_TIMESTAMP()/NOW() agree
	// with the UTC values Go writes (loc=UTC). Without it, time-bucketed queries
	// (traffic trend, error-rate series) compute keys in the server's local TZ
	// and never match Go's UTC bucket keys -> empty/zeroed charts.
	return fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?parseTime=true&loc=UTC&time_zone=%%27%%2B00%%3A00%%27&charset=utf8mb4&multiStatements=true%s",
		db.User, password, db.Host, db.Port, db.Name, tls)
}

// BuildSQLiteDSN validates a wizard database filename and returns the cleaned
// relative filename for install state and the escaped DSN for SQLite.
func BuildSQLiteDSN(path string) (cleanPath, dsn string, err error) {
	path = strings.TrimSpace(path)
	if path == "" {
		path = "./data/hpg.db"
	}
	path = filepath.Clean(path)
	if path == "." || !filepath.IsLocal(path) || strings.ContainsRune(path, 0) {
		return "", "", fmt.Errorf("sqlite path must be a relative file path within the app dir")
	}

	cwd, err := os.Getwd()
	if err != nil {
		return "", "", fmt.Errorf("get app dir: %w", err)
	}
	root, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return "", "", fmt.Errorf("resolve app dir: %w", err)
	}
	parent, err := filepath.EvalSymlinks(filepath.Join(root, filepath.Dir(path)))
	if err != nil {
		return "", "", fmt.Errorf("resolve sqlite parent directory: %w", err)
	}
	rel, err := filepath.Rel(root, parent)
	if err != nil || !filepath.IsLocal(rel) {
		return "", "", fmt.Errorf("sqlite parent directory is outside the app dir")
	}

	// SQLite can create the database and these sidecars. Check the final
	// entries without following links, including dangling links.
	filename := filepath.Join(parent, filepath.Base(path))
	for _, suffix := range []string{"", "-journal", "-wal", "-shm"} {
		info, err := os.Lstat(filename + suffix)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", "", fmt.Errorf("check sqlite file: %w", err)
		}
		if !info.Mode().IsRegular() {
			return "", "", fmt.Errorf("sqlite file and sidecars must be regular files")
		}
	}

	// The driver decodes percent escapes when it opens file URIs. Escape
	// the resolved filename before adding the fixed connection options.
	uriPath := url.URL{Path: filepath.ToSlash(filename)}
	query := url.Values{"_pragma": {"journal_mode(WAL)", "busy_timeout(5000)"}}
	return path, "file:" + uriPath.EscapedPath() + "?" + query.Encode(), nil
}
