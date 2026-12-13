package routes

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestPushNodeConfig_SerializesAcrossReplicas(t *testing.T) {
	base := openTestDB(t)
	t.Cleanup(func() { _ = base.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cfg, err := mysql.ParseDSN(os.Getenv("TEST_DB_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName = fmt.Sprintf("hpg_push_test_%d", time.Now().UnixNano())
	if _, err := base.ExecContext(ctx, "CREATE DATABASE "+cfg.DBName); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = base.Exec("DROP DATABASE " + cfg.DBName) })
	previous := store.Driver()
	t.Cleanup(func() { store.SetDriver(previous) })
	open := func() *Service {
		db, err := store.Open(ctx, "mysql", cfg.FormatDSN(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return outboxSvc(db)
	}
	first, other := open(), open()
	if err := store.RunMigrations(ctx, first.DB, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatal(err)
	}

	loads := make(chan []string, 4)
	release := make(chan struct{})
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		loads <- hostsInConfig(string(body))
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer node.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	nodeID := seedNodeAndRoute(t, first.DB, node.URL, "existing.example")
	firstDone := make(chan error, 1)
	go func() { firstDone <- first.Resync(ctx, nodeID) }()
	select {
	case <-loads:
	case err := <-firstDone:
		t.Fatalf("first push ended before /load: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	addRoute(t, other.DB, nodeID, "added.example")
	if err := other.markPushPending(ctx, other.DB, nodeID); err != nil {
		t.Fatal(err)
	}

	waitCtx, stopWait := context.WithTimeout(ctx, 250*time.Millisecond)
	err = other.Resync(waitCtx, nodeID)
	stopWait()
	if err == nil {
		t.Fatal("second replica did not wait for the first")
	}
	select {
	case <-loads:
		t.Fatal("second replica sent /load while the first was still applying")
	default:
	}
	if _, pending := readPending(t, other.DB, nodeID); !pending {
		t.Fatal("lock contention settled a pending push")
	}

	close(release)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if _, pending := readPending(t, other.DB, nodeID); !pending {
		t.Fatal("first push settled a change made during /load")
	}
	if err := other.Resync(ctx, nodeID); err != nil {
		t.Fatal(err)
	}
	if hosts := <-loads; !slices.Contains(hosts, "added.example") {
		t.Fatalf("second push did not build from current state: %v", hosts)
	}
	if _, pending := readPending(t, other.DB, nodeID); pending {
		t.Fatal("successful current push left a pending marker")
	}
}
