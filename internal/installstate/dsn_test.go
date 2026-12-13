package installstate

import (
	"testing"

	"github.com/go-sql-driver/mysql"
)

func TestBuildDSNSeparatesDatabaseNameFromOptions(t *testing.T) {
	db := DBState{Host: "db.example", Port: 3306, Name: "panel?options=literal", TLS: true}
	cfg, err := mysql.ParseDSN(BuildDSN(db, "test"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBName != db.Name || cfg.Params["options"] != "" {
		t.Fatalf("database name did not round trip: %q", cfg.DBName)
	}
	if cfg.TLS == nil || cfg.TLS.InsecureSkipVerify || cfg.TLS.ServerName != db.Host || cfg.AllowFallbackToPlaintext {
		t.Fatal("expected verified TLS with no plaintext fallback")
	}
}
