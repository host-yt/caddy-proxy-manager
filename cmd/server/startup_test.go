package main

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/config"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/handlers"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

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
