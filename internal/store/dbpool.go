package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "modernc.org/sqlite"
)

// sqlDriverName maps our driver name to the sql.Open driver name.
func sqlDriverName(driver string) string {
	if driver == "sqlite3" {
		// modernc.org/sqlite registers as "sqlite".
		return "sqlite"
	}
	return "mysql"
}

// Keep the endpoint on the pool itself. A wizard reconnect can replace the
// pool, and its settings can differ from both the environment and other pools.
type mysqlPoolDriver struct {
	driver.Driver
	addr string
}

type mysqlConnector struct {
	driver.Connector
	poolDriver mysqlPoolDriver
}

func (c mysqlConnector) Driver() driver.Driver { return c.poolDriver }

// MySQLAddress returns the TCP address used by a pool opened here. A known
// non-TCP pool has an empty address. The DSN stays private to the connector.
func MySQLAddress(db *sql.DB) (string, bool) {
	d, ok := db.Driver().(mysqlPoolDriver)
	return d.addr, ok
}

// NewMySQLPool constructs the pool without dialing. Open configures and pings it.
func NewMySQLPool(dsn string) (*sql.DB, error) {
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	d := mysqlPoolDriver{Driver: connector.Driver()}
	switch cfg.Net {
	case "tcp", "tcp4", "tcp6":
		d.addr = cfg.Addr
	}
	return sql.OpenDB(mysqlConnector{Connector: connector, poolDriver: d}), nil
}

// Open opens a DB pool for the given driver with sensible defaults and pings until
// timeout. Returns the *sql.DB ready to use.
func Open(ctx context.Context, driver, dsn string, timeout time.Duration) (*sql.DB, error) {
	var db *sql.DB
	var err error
	if driver == "sqlite3" {
		db, err = sql.Open(sqlDriverName(driver), withSQLiteForeignKeys(dsn))
	} else {
		db, err = NewMySQLPool(dsn)
	}
	if err != nil {
		return nil, fmt.Errorf("sql open: %w", err)
	}

	if driver == "sqlite3" {
		// SQLite is single-writer; one open conn avoids SQLITE_BUSY races.
		// ForUpdate() also leans on this: it drops the FOR UPDATE clause on
		// SQLite precisely because a single connection means the read and the
		// write it guards cannot interleave. Raising this limit reintroduces
		// the races those row locks prevent on MySQL.
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
	} else {
		// Sized for: 6 leader-only background workers + burst logins (each may
		// hold a conn through an Argon2 verify) + concurrent admin/client page
		// loads + Prometheus gauge callbacks. 25 saturated under modest login
		// bursts and starved the background sweeps (they appeared hung).
		db.SetMaxOpenConns(50)
		db.SetMaxIdleConns(15)
		// Shorter lifetime detects stale conns (failovered DB, restarted proxy)
		// faster and recycles idle ones sooner.
		db.SetConnMaxLifetime(15 * time.Minute)
		db.SetConnMaxIdleTime(3 * time.Minute)
	}

	SetDriver(driver)

	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	for {
		err := db.PingContext(pingCtx)
		if err == nil {
			if driver == "sqlite3" {
				if err := requireSQLiteForeignKeys(pingCtx, db); err != nil {
					_ = db.Close()
					return nil, err
				}
			}
			return db, nil
		}
		if pingCtx.Err() != nil {
			_ = db.Close()
			return nil, fmt.Errorf("db ping timeout: %w", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// withSQLiteForeignKeys enables FK enforcement on every pooled connection.
// modernc ignores mattn-style "_foreign_keys=on"; only _pragma is honoured.
func withSQLiteForeignKeys(dsn string) string {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "_pragma=foreign_keys(1)"
}

func requireSQLiteForeignKeys(ctx context.Context, db *sql.DB) error {
	var on int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&on); err != nil {
		return fmt.Errorf("sqlite foreign_keys check: %w", err)
	}
	if on != 1 {
		return fmt.Errorf("sqlite foreign key enforcement is not active")
	}
	return nil
}

// Ping is a one-shot connectivity test without holding the pool.
// Used by the install wizard to validate a DSN before saving.
func Ping(ctx context.Context, driver, dsn string) error {
	db, err := sql.Open(sqlDriverName(driver), dsn)
	if err != nil {
		return fmt.Errorf("sql open: %w", err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping: %w", err)
	}
	return nil
}
