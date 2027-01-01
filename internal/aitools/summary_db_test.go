package aitools

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func TestSystemSummaryCountsSucceededBackups(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "summary.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, q := range []string{
		`INSERT INTO backup_destinations (id, name, kind, config_enc) VALUES (1, 'd', 'local', 'x')`,
		`INSERT INTO backup_jobs (destination_id, kind, status, size_bytes) VALUES
			(1, 'scheduled', 'succeeded', 40), (1, 'manual', 'succeeded', 2), (1, 'scheduled', 'failed', 900)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	out, err := (&Registry{db: db}).systemSummary(t.Context(), nil)
	if err != nil || !strings.Contains(out, `"backup_storage_bytes":42`) {
		t.Fatalf("summary = %s, err = %v", out, err)
	}
}
