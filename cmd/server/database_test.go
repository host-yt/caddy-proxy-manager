package main

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/config"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/wgpeer"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/handlers"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/sms"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func TestReconnectFailureRequiresRestartAfterInstall(t *testing.T) {
	state, err := installstate.New(t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	defer store.SetDriver(store.Driver())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := &handlers.Wizard{State: state, Logger: slog.Default()}
	if err := state.Save(&installstate.State{Installed: true}); err != nil {
		t.Fatal(err)
	}
	if err := reconnectDatabase(ctx, w); err == nil {
		t.Fatal("installed panel accepted a missing database configuration")
	}
	for _, installed := range []bool{false, true} {
		s := &installstate.State{Installed: installed, DBDriver: "sqlite3", DB: &installstate.DBState{SQLitePath: t.TempDir()}}
		if err := state.Save(s); err != nil {
			t.Fatal(err)
		}
		if err := reconnectDatabase(ctx, w); (err != nil) != installed {
			t.Errorf("installed=%t: reconnect error = %v", installed, err)
		}
	}
}

func TestWizardBindsPanelServices(t *testing.T) {
	state, err := installstate.New(t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	defer store.SetDriver(store.Driver())
	ctx := t.Context()
	h := &handlers.AdminHandlers{State: state, WGPeers: &wgpeer.Service{}, SMS: sms.New(nil, slog.Default())}
	if _, err := h.SMS.CurrentConfig(ctx); err != nil {
		t.Fatal(err)
	}
	w := &handlers.Wizard{State: state}
	newDBBinder(w)(func(db *sql.DB) { bindPanelServices(h, db) })
	if err := state.Save(&installstate.State{DBDriver: "sqlite3", DB: &installstate.DBState{
		SQLitePath: sqlitetest.MigratedCopy(t, "panel.db"),
	}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer w.DB().Close()
	if _, err := w.DB().Exec("INSERT OR REPLACE INTO settings (`key`, value, is_encrypted) VALUES ('sms.enabled', '1', 0)"); err != nil {
		t.Fatal(err)
	}
	if cfg, err := h.SMS.CurrentConfig(ctx); err != nil || !cfg.Enabled {
		t.Fatalf("SMS config was not refreshed: %v", err)
	}
	if h.WGPeers.DB != w.DB() || h.AIFactory == nil || h.AIFactory.DB != w.DB() || h.ChatStore == nil || h.AITools == nil {
		t.Fatal("panel services were not bound to the wizard pool")
	}
	if _, err := h.WGPeers.PeersForNode(ctx, 1, false); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ChatStore.ListSessions(ctx, 1, 10, 0); err != nil {
		t.Fatal(err)
	}
	if out, err := h.AITools.Call(ctx, "list_nodes", nil); err != nil || !strings.Contains(out, `"nodes"`) {
		t.Fatalf("list_nodes: %s, %v", out, err)
	}
}

func TestResumedWizardRebindsReplacementDB(t *testing.T) {
	defer store.SetDriver(store.Driver())
	state, err := installstate.New(t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Save(&installstate.State{
		Profile: "homelab", DBDriver: "sqlite3",
		DB: &installstate.DBState{SQLitePath: sqlitetest.MigratedCopy(t, "saved.db")},
	}); err != nil {
		t.Fatal(err)
	}
	w := &handlers.Wizard{State: state, Logger: slog.Default(), Migrations: proxygateway.MigrationsFS, MigDir: "migrations"}
	if err := reconnectDatabase(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	old := w.DB()
	defer old.Close()
	h := &handlers.AdminHandlers{State: state, WGPeers: &wgpeer.Service{}, SMS: sms.New(nil, slog.Default())}
	bind := newDBBinder(w)
	var other *sql.DB
	bind(func(db *sql.DB) { other = db })
	bind(func(db *sql.DB) { bindPanelServices(h, db) })
	if other != old || h.WGPeers.DB != old {
		t.Fatal("saved pool was not bound immediately")
	}

	t.Chdir(filepath.Dir(sqlitetest.MigratedCopy(t, "replacement.db")))
	req := httptest.NewRequest(http.MethodPost, "/install/db", strings.NewReader("db_driver=sqlite3&sqlite_path=replacement.db"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	w.DBSubmit(rec, req)
	db := w.DB()
	defer db.Close()
	if rec.Code != http.StatusSeeOther || db == old || old.Ping() == nil {
		t.Fatalf("DB step did not replace the saved pool (HTTP %d)", rec.Code)
	}
	if other != db || h.WGPeers.DB != db || h.SMS.DB != db || h.AIFactory.DB != db {
		t.Fatal("services still bound to the closed pool")
	}
	if _, err := h.ChatStore.ListSessions(t.Context(), 1, 10, 0); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentWizardDBSubmissionsBindInOrder(t *testing.T) {
	defer store.SetDriver(store.Driver())
	state, err := installstate.New(t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Save(&installstate.State{Profile: "homelab"}); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Dir(sqlitetest.MigratedCopy(t, "panel.db")))
	w := &handlers.Wizard{State: state, Logger: slog.Default(), Migrations: proxygateway.MigrationsFS, MigDir: "migrations"}
	submit := func() {
		req := httptest.NewRequest(http.MethodPost, "/install/db", strings.NewReader("db_driver=sqlite3&sqlite_path=panel.db"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		w.DBSubmit(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Errorf("DB submission returned HTTP %d", rec.Code)
		}
	}

	// Stall the first binder before it assigns the pool. Without serialization
	// the second request can finish first and leave the last binder stale.
	entered := make(chan *sql.DB, 2)
	bound := make(chan *sql.DB, 2)
	release := make(chan struct{})
	newDBBinder(w)(func(db *sql.DB) {
		entered <- db
		<-release
		bound <- db
	})
	done := make(chan struct{}, 2)
	go func() { submit(); done <- struct{}{} }()
	var first *sql.DB
	select {
	case first = <-entered:
	case <-done:
		t.Fatal("first submission did not bind a pool")
	}
	go func() { submit(); done <- struct{}{} }()
	select {
	case <-entered:
		t.Error("second pool bound while the first callback was still running")
	case <-time.After(250 * time.Millisecond):
	}
	close(release)
	<-done
	<-done
	db := w.DB()
	defer db.Close()
	if len(bound) != 2 || <-bound != first || <-bound != db || first == db {
		t.Fatal("bindings did not follow pool replacement order")
	}
	if first.Ping() == nil || db.Ping() != nil {
		t.Fatal("expected only the last bound pool to be open")
	}
}

func TestAskURLs(t *testing.T) {
	cfg := &config.Config{}
	cfg.App.URL = "https://panel.example:8443/"
	const public = "https://panel.example:8443"
	for _, tc := range []struct{ internal, local, remote string }{
		{"", "http://app:8080", public},
		{"http://app:8080/", "http://app:8080", public},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080", public},
		{" http://10.66.0.1:8080/ ", "http://10.66.0.1:8080", "http://10.66.0.1:8080"},
		{"https://panel.mesh.example/", "https://panel.mesh.example", "https://panel.mesh.example"},
	} {
		t.Setenv("APP_INTERNAL_URL", tc.internal)
		if got := buildAskURL(cfg, true); got != tc.remote+"/internal/ask" {
			t.Errorf("remote ask with %q: got %q", tc.internal, got)
		}
		if got := buildAskURL(cfg, false); got != tc.local+"/internal/ask" {
			t.Errorf("local ask with %q: got %q", tc.internal, got)
		}
	}
}
