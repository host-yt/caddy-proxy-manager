package installstate

import (
	"fmt"

	"github.com/go-sql-driver/mysql"
)

// BuildDSN constructs a go-sql-driver/mysql DSN from a DBState plus a
// plaintext password (caller decrypts the cipher).
func BuildDSN(db DBState, password string) string {
	cfg := mysql.NewConfig()
	cfg.User = db.User
	cfg.Passwd = password
	cfg.Net = "tcp"
	cfg.Addr = fmt.Sprintf("%s:%d", db.Host, db.Port)
	cfg.DBName = db.Name
	cfg.ParseTime = true
	cfg.MultiStatements = true
	if db.TLS {
		cfg.TLSConfig = "true"
	}
	// time_zone='+00:00' pins the session to UTC so UNIX_TIMESTAMP()/NOW() agree
	// with the UTC values Go writes (loc=UTC). Without it, time-bucketed queries
	// (traffic trend, error-rate series) compute keys in the server's local TZ
	// and never match Go's UTC bucket keys -> empty/zeroed charts.
	cfg.Params = map[string]string{
		"charset":   "utf8mb4",
		"time_zone": "'+00:00'",
	}
	// FormatDSN escapes the database name before adding driver options.
	return cfg.FormatDSN()
}

// BuildSQLiteDSN returns the modernc/sqlite DSN for the given file path.
func BuildSQLiteDSN(path string) string {
	if path == "" {
		path = "./data/hpg.db"
	}
	return "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
}
