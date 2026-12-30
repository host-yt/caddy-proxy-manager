package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/wireguard"
)

func TestMeshWriterRunsBeforeFirstTick(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	writes := 0
	runMeshWriter(ctx, slog.Default(), func(context.Context) error {
		writes++
		cancel()
		return nil
	})
	if writes != 1 {
		t.Fatalf("got %d startup writes, want 1", writes)
	}
}

// Mesh mode off must not freeze a wg0.conf the sidecar is already running:
// node removals would never reach the live interface.
func TestWriteMeshConfigWhileDisabled(t *testing.T) {
	ctx := context.Background()
	cw := &wireguard.ConfigWriter{Dir: t.TempDir()}
	off := wireguard.ControlPlane{} // disabled, and no keypair: Render refuses it

	if err := writeMeshConfig(ctx, nil, off, cw); !errors.Is(err, errWGDisabled) {
		t.Fatalf("never-written mesh: err = %v, want errWGDisabled", err)
	}
	if _, err := os.Stat(filepath.Join(cw.Dir, "wg0.conf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a disabled, never-written mesh got a config: %v", err)
	}

	if err := os.WriteFile(filepath.Join(cw.Dir, "wg0.conf"), []byte("[Interface]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Reaching Render (which rejects the missing keypair) proves the write
	// was attempted instead of skipped as disabled.
	if err := writeMeshConfig(ctx, nil, off, cw); err == nil || errors.Is(err, errWGDisabled) {
		t.Fatalf("live mesh while disabled: err = %v, want a render attempt", err)
	}
}
