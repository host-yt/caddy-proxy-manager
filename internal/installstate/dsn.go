package installstate

import (
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// RequireDBTLS is the deployment's DB_TLS floor, set once at startup. When
// true every MySQL DSN built here uses verified TLS, whatever the wizard saved:
// an unticked checkbox must not downgrade a deployment that requires TLS.
var RequireDBTLS bool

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
	if db.TLS || RequireDBTLS {
		cfg.TLSConfig = "true"
	}
	return cfg.FormatDSN()
}

// BuildSQLiteDSN returns the modernc/sqlite DSN for the given file path. The
// driver opens it as a SQLite URI, which percent-decodes the path and ends it
// at '?' or '#'; escaping those keeps the file the one the caller validated.
func BuildSQLiteDSN(path string) string {
	if path == "" {
		path = "./data/hpg.db"
	}
	path = strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(path)
	return "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
}
