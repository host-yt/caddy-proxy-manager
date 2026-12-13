package installstate

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

func TestBuildDSN(t *testing.T) {
	for _, tc := range []struct {
		label string
		name  string
		tls   bool
	}{
		{label: "ordinary name", name: "hostyt_proxy"},
		{label: "reserved characters", name: "schema?name&literal=50%/测试", tls: true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			const password = "test:/@?%password"
			db := DBState{Host: "db.example", Port: 3307, Name: tc.name, User: "installer", TLS: tc.tls}
			dsn := BuildDSN(db, password)
			cfg, err := mysql.ParseDSN(dsn)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.DBName != db.Name || cfg.AllowAllFiles {
				t.Fatalf("unexpected database name or file policy: name=%q, AllowAllFiles=%t", cfg.DBName, cfg.AllowAllFiles)
			}
			if cfg.User != db.User || cfg.Passwd != password || cfg.Net != "tcp" || cfg.Addr != "db.example:3307" {
				t.Fatal("connection fields did not round trip")
			}
			if (cfg.TLS != nil) != db.TLS || !cfg.ParseTime || !cfg.MultiStatements || cfg.Loc != time.UTC {
				t.Fatal("connection options did not round trip")
			}
			// The driver consumes charset into a private field when parsing.
			options, err := url.ParseQuery(dsn[strings.LastIndexByte(dsn, '?')+1:])
			if err != nil {
				t.Fatal(err)
			}
			if options.Get("charset") != "utf8mb4" || cfg.Params["time_zone"] != "'+00:00'" {
				t.Fatal("session charset or time zone was lost")
			}
		})
	}
}
