package installstate

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// BuildDSN constructs a go-sql-driver/mysql DSN from a DBState plus a
// plaintext password (caller decrypts the cipher). Fields go through
// mysql.Config so installer input stays data: a database name like
// "x?allowAllFiles=true" must not become a driver option.
func BuildDSN(db DBState, password string) string {
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.DBName = db.User, password, db.Name
	cfg.Net = "tcp"
	cfg.Addr = net.JoinHostPort(strings.Trim(db.Host, "[]"), strconv.Itoa(db.Port))
	cfg.ParseTime, cfg.Loc = true, time.UTC
	cfg.MultiStatements = true
	// time_zone='+00:00' pins the session to UTC so UNIX_TIMESTAMP()/NOW() agree
	// with the UTC values Go writes (loc=UTC). Without it, time-bucketed queries
	// (traffic trend, error-rate series) compute keys in the server's local TZ
	// and never match Go's UTC bucket keys -> empty/zeroed charts.
	cfg.Params = map[string]string{"charset": "utf8mb4", "time_zone": "'+00:00'"}
	if db.TLS {
		cfg.TLSConfig = "true"
	}
	return cfg.FormatDSN()
}

// ErrPlaintextRemoteDB: the MySQL/MariaDB host is not local and the saved
// connection has no TLS, so the password and every query would cross the
// network in clear.
var ErrPlaintextRemoteDB = errors.New("database host is not local and TLS is off: " +
	"set DB_TLS=true to connect with verified TLS, or DB_ALLOW_PLAINTEXT=true to accept a plaintext connection")

// IsLocalDBHost reports whether host stays on this machine or the container
// network: localhost, a loopback IP, a unix socket path, or a single-label
// name such as the compose service "mariadb". Any other IP, private ones
// included, and any dotted name count as remote.
func IsLocalDBHost(host string) bool {
	h := strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), ".")
	if h == "" || strings.HasPrefix(h, "/") || strings.EqualFold(h, "localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.IsLoopback()
	}
	return !strings.Contains(h, ".")
}

// ApplyDBTLSPolicy returns the state to connect with. A local host, or one
// already on TLS, passes unchanged. A remote host without TLS is switched to
// TLS when DB_TLS=true, passes in plaintext with a warning when
// DB_ALLOW_PLAINTEXT=true, and is refused otherwise.
func ApplyDBTLSPolicy(db DBState) (DBState, error) {
	return applyDBTLSPolicy(db, envOn("DB_TLS"), envOn("DB_ALLOW_PLAINTEXT"))
}

func applyDBTLSPolicy(db DBState, forceTLS, allowPlaintext bool) (DBState, error) {
	switch {
	case db.TLS || IsLocalDBHost(db.Host):
		return db, nil
	case forceTLS:
		db.TLS = true
		return db, nil
	case allowPlaintext:
		slog.Warn("database connection is plaintext to a non-local host (DB_ALLOW_PLAINTEXT=true)", "host", db.Host)
		return db, nil
	}
	return db, fmt.Errorf("%w (host %q)", ErrPlaintextRemoteDB, db.Host)
}

func envOn(k string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// CheckSQLitePath refuses a new SQLite path the driver would not open
// literally: it opens the DSN as a URI, which percent-decodes the path and
// ends it at '?' or '#', so such a path names a different file than the one
// validated.
func CheckSQLitePath(path string) error {
	if strings.ContainsAny(path, "%?#") {
		return fmt.Errorf("sqlite path %q must not contain %%, ? or #", path)
	}
	return nil
}

// BuildSQLiteDSN returns the modernc/sqlite DSN for the given file path. The
// path is not escaped: a path saved by an older install keeps opening the file
// it always opened. New paths go through CheckSQLitePath first.
func BuildSQLiteDSN(path string) string {
	if path == "" {
		path = "./data/hpg.db"
	}
	return "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
}
