package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestForwardAccessLogsSkipsOversizedRecord(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	pos := forwardPosPath(dir, path)
	const before = "{\"event\":1}\n"
	const after = "{\"event\":2}\n"
	// Span more than two read windows, with the next line in the same window
	// as the oversized record's terminator.
	record := append([]byte(before), bytes.Repeat([]byte{'x'}, (16<<20)+1)...)
	record = append(record, '\n')
	skipTo := int64(len(record))
	if err := os.WriteFile(path, append(record, after...), 0o600); err != nil {
		t.Fatal(err)
	}

	type delivery struct {
		body string
		pos  int64
	}
	deliveries := make(chan delivery, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case deliveries <- delivery{string(body), readForwardPos(pos)}:
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		forwardAccessLogs(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), config{
			PanelURL: srv.URL, AccessLogPath: path, StateDir: dir,
		})
	}()
	defer func() {
		cancel()
		<-done
		srv.Close()
	}()

	for _, want := range []delivery{{before, -1}, {after, skipTo}} {
		select {
		case got := <-deliveries:
			if got.body != want.body || got.pos != want.pos {
				t.Fatalf("delivery: got %d bytes at offset %d, want %q at offset %d",
					len(got.body), got.pos, want.body, want.pos)
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %q at offset %d", want.body, want.pos)
		}
	}
}

// initForwardOffset must never silently skip an existing backlog on a fresh
// start: with no (or a corrupt) sidecar it returns 0 so the backlog is
// forwarded once, unless tail-only is explicitly requested.
func TestInitForwardOffset(t *testing.T) {
	dir := t.TempDir()
	pos := filepath.Join(dir, "log.hpgpos")

	// No sidecar, default: forward the whole existing file once.
	if got := initForwardOffset(pos, 500, false); got != 0 {
		t.Errorf("missing sidecar default: want 0, got %d", got)
	}
	// No sidecar, tail-only opt-in: skip the backlog (start at EOF).
	if got := initForwardOffset(pos, 500, true); got != 500 {
		t.Errorf("missing sidecar tail-only: want 500, got %d", got)
	}

	// Valid saved offset within the file: resume there.
	if err := os.WriteFile(pos, []byte("123\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := initForwardOffset(pos, 500, false); got != 123 {
		t.Errorf("resume: want 123, got %d", got)
	}
	// tail-only must NOT override a real saved offset.
	if got := initForwardOffset(pos, 500, true); got != 123 {
		t.Errorf("resume with tail-only: want 123, got %d", got)
	}

	// Saved offset past EOF (rotation/truncation): re-read from 0.
	if err := os.WriteFile(pos, []byte("999"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := initForwardOffset(pos, 500, false); got != 0 {
		t.Errorf("rotation: want 0, got %d", got)
	}

	// Corrupt sidecar, default: treat as first run -> 0, never silent EOF loss.
	if err := os.WriteFile(pos, []byte("not-a-number"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := initForwardOffset(pos, 500, false); got != 0 {
		t.Errorf("corrupt sidecar default: want 0, got %d", got)
	}
}

// writeForwardPos/readForwardPos must round-trip so restarts resume instead of
// replaying the whole log.
func TestForwardPosRoundTrip(t *testing.T) {
	pos := filepath.Join(t.TempDir(), "rt.hpgpos")
	if got := readForwardPos(pos); got != -1 {
		t.Errorf("absent sidecar: want -1, got %d", got)
	}
	if err := writeForwardPos(pos, 4096); err != nil {
		t.Fatalf("writeForwardPos: %v", err)
	}
	if got := readForwardPos(pos); got != 4096 {
		t.Errorf("round-trip: want 4096, got %d", got)
	}
}

// forwardPosPath must keep the sidecar out of the (read-only) log dir when a
// writable state dir is configured, and fall back beside the log otherwise.
func TestForwardPosPath(t *testing.T) {
	if got := forwardPosPath("", "/var/log/caddy/waf-audit.log"); got != "/var/log/caddy/waf-audit.log.hpgpos" {
		t.Errorf("legacy fallback: got %q", got)
	}
	if got := forwardPosPath("/var/lib/hpg", "/var/log/caddy/waf-audit.log"); got != "/var/lib/hpg/waf-audit.log.hpgpos" {
		t.Errorf("state dir: got %q", got)
	}
	// Distinct logs must not collide inside the state dir.
	a := forwardPosPath("/state", "/var/log/caddy/access.log")
	b := forwardPosPath("/state", "/var/log/caddy/waf-audit.log")
	if a == b {
		t.Errorf("offset paths collided: %q", a)
	}
}
