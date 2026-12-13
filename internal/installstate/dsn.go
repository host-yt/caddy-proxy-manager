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
		if db.TLSCAPEM != "" {
			// An unusable pin keeps "true": system-root verification then
			// fails closed instead of connecting unverified.
			if name, err := registerPinnedCA(db.TLSCAPEM); err == nil {
				cfg.TLSConfig = name
			} else {
				slog.Error("database TLS: pinned CA unusable", "err", err)
			}
		}
	}
	return cfg.FormatDSN()
}

// ErrPlaintextRemoteDB: the MySQL/MariaDB host is not local and the saved
// connection has no TLS, so the password and every query would cross the
// network in clear.
var ErrPlaintextRemoteDB = errors.New("database host is not local and TLS is off, " +
	"and DB_REQUIRE_TLS=true refuses that: enable TLS on the connection or unset DB_REQUIRE_TLS")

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
// already on TLS, passes unchanged. A remote host without TLS is refused when
// DB_REQUIRE_TLS=true and passes with a warning otherwise, so an install that
// has always run plaintext keeps starting after an upgrade.
//
// DB_TLS_OFF=true drops a saved TLS setting first: the way back when the
// server's certificate changed and the panel no longer connects.
func ApplyDBTLSPolicy(db DBState) (DBState, error) {
	if envOn("DB_TLS_OFF") && db.TLS {
		slog.Warn("DB_TLS_OFF=true: ignoring the saved database TLS setting", "host", db.Host)
		db.TLS, db.TLSCAPEM = false, ""
	}
	return applyDBTLSPolicy(db, envOn("DB_REQUIRE_TLS"))
}

func applyDBTLSPolicy(db DBState, requireTLS bool) (DBState, error) {
	if db.TLS || IsLocalDBHost(db.Host) {
		return db, nil
	}
	if requireTLS {
		return db, fmt.Errorf("%w (host %q)", ErrPlaintextRemoteDB, db.Host)
	}
	slog.Warn("database connection is plaintext to a non-local host; enable TLS, and set DB_REQUIRE_TLS=true to refuse plaintext", "host", db.Host)
	return db, nil
}

// EnvOn reports whether a boolean env flag (1/true/yes/on) is set.
func EnvOn(k string) bool { return envOn(k) }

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
