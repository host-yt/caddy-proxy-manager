package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// A slow disk or a closed browser tab must not interrupt the migrations:
// MySQL cannot roll a half-applied file back, so every retry would fail.
func TestWizardMigrateSurvivesRequestDeadline(t *testing.T) {
	prev := store.Driver()
	defer store.SetDriver(prev)
	db, err := store.Open(context.Background(), "sqlite3", filepath.Join(t.TempDir(), "install.db"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := &Wizard{Migrations: proxygateway.MigrationsFS, MigDir: "migrations"}
	r := httptest.NewRequest(http.MethodPost, "/install/db", nil).WithContext(ctx)
	if err := w.migrate(httptest.NewRecorder(), r, db); err != nil {
		t.Fatalf("migrations stopped with the request: %v", err)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM settings").Scan(&n); err != nil {
		t.Fatalf("schema incomplete: %v", err)
	}
}
