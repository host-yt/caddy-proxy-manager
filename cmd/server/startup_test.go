package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/config"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/handlers"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestRetentionRunsOnLeadershipAndWaitsForCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls atomic.Int32 // the sweep runs on another goroutine
		go runRetention(ctx, func(context.Context) {
			calls.Add(1)
			time.Sleep(70 * time.Minute)
		})
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatalf("initial sweeps = %d, want 1", calls.Load())
		}
		time.Sleep(129 * time.Minute)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatalf("early repeat after slow sweep, calls = %d", calls.Load())
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatalf("hourly sweeps = %d, want 2", calls.Load())
		}
		cancel()
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatalf("swept after leadership ended, calls = %d", calls.Load())
		}
	})
}

func TestStartupMessages(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.SIEMWebhook = "https://user:private@example.test/%zz"
	err := run(cfg, slog.Default())
	if err == nil || err.Error() != "invalid AUDIT_SIEM_WEBHOOK" || startupMessage(err) != err.Error() {
		t.Fatalf("unexpected webhook failure: %v", err)
	}
	if got := startupMessage(errors.New("private")); got != "unexpected server failure" {
		t.Fatalf("unexpected fallback: %s", got)
	}
	if !strings.Contains(startupMessage(store.ErrTelemetryDrain), "HPG_TELEMETRY_DRAINED=1") {
		t.Fatal("missing drain instructions")
	}
	if got := startupMessage(fmt.Errorf("x: %w", store.ErrMigrationLocked)); !strings.Contains(got, "another panel instance") {
		t.Fatalf("lock timeout: %s", got)
	}
}

func TestReconnectFailureByInstallState(t *testing.T) {
	state, err := installstate.New(t.TempDir(), strings.Repeat("x", 32))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	wizard := &handlers.Wizard{State: state, Logger: slog.New(slog.NewTextHandler(&logs, nil))}
	for _, installed := range []bool{false, true} {
		logs.Reset()
		if err := state.Save(&installstate.State{Installed: installed, DB: &installstate.DBState{
			Host: "localhost", PasswordCipher: "invalid!",
		}}); err != nil {
			t.Fatal(err)
		}
		err := reconnectDatabase(t.Context(), wizard)
		if installed {
			if err == nil || err.Error() != "installed database reconnection failed, check saved database settings and connectivity" ||
				startupMessage(err) != err.Error() || logs.Len() != 0 {
				t.Fatalf("installed: err=%v logs=%s", err, logs.String())
			}
		} else if err != nil || !strings.Contains(logs.String(), "Database reconnection failed. Retry the database step in the setup wizard.") {
			t.Fatalf("wizard: err=%v logs=%s", err, logs.String())
		}
	}
}
