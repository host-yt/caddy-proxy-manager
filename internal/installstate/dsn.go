package installstate

import (
	"fmt"
	"net"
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
