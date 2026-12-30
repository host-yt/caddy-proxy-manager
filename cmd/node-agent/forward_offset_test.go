package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A record larger than the 8 MiB read window must not wedge the forwarder:
// it is skipped and the next record still reaches the panel.
func TestForwardAccessLogsSkipsOversizedRecord(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	const next = `{"event":"after"}` + "\n"
	data := append(bytes.Repeat([]byte{'x'}, (8<<20)+100), '\n')
	if err := os.WriteFile(path, append(data, next...), 0o600); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- string(body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		forwardAccessLogs(ctx, testLogger(), config{PanelURL: srv.URL, AccessLogPath: path, StateDir: dir})
	}()
	defer func() { cancel(); <-done }()
	select {
	case body := <-got:
		if !strings.HasSuffix(body, next) || len(body) > 1<<20 {
			t.Fatalf("unexpected batch (%d bytes), want the skipped record's tail plus %q", len(body), next)
		}
	case <-ctx.Done():
		t.Fatal("forwarder stalled on the oversized record")
	}
}

// A lost acknowledgement must replay the exact body, then resume at its end
// in the rotated file before moving on to the new log.
func TestForwardAccessLogsRetryAcrossRotationAndRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	const first = `{"event":1}` + "\n"
	const second = `{"event":2}` + "\n"
	const third = `{"event":3}` + "\n"
	if err := os.WriteFile(path, []byte(first), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	run := func(status int, want ...string) {
		t.Helper()
		got := make(chan string, 4)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			got <- string(body)
			w.WriteHeader(status)
		}))
		defer srv.Close()
		runCtx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			forwardAccessLogs(runCtx, testLogger(), config{PanelURL: srv.URL, AccessLogPath: path, StateDir: dir})
		}()
		defer func() { stop(); <-done }()
		for _, expected := range want {
			select {
			case body := <-got:
				if body != expected {
					t.Fatalf("got batch %q, want %q", body, expected)
				}
			case <-ctx.Done():
				t.Fatalf("timed out waiting for %q", expected)
			}
		}
	}
	run(http.StatusServiceUnavailable, first)
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".1", []byte(first+second), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(third), 0o600); err != nil {
		t.Fatal(err)
	}
	run(http.StatusNoContent, first, second, third)
}

// startOffset must never silently skip an existing backlog on a fresh
// start: with no (or a corrupt) sidecar it returns 0 so the backlog is
// forwarded once, unless tail-only is explicitly requested.
func TestInitForwardOffset(t *testing.T) {
	dir := t.TempDir()
	pos := filepath.Join(dir, "log.hpgpos")

	// No sidecar, default: forward the whole existing file once.
	if got := readForwardPos(pos).startOffset(500, false); got != 0 {
		t.Errorf("missing sidecar default: want 0, got %d", got)
	}
	// No sidecar, tail-only opt-in: skip the backlog (start at EOF).
	if got := readForwardPos(pos).startOffset(500, true); got != 500 {
		t.Errorf("missing sidecar tail-only: want 500, got %d", got)
	}

	// Valid saved offset within the file: resume there.
	if err := writeForwardPos(pos, forwardPos{123, "15:1234"}); err != nil {
		t.Fatal(err)
	}
	if got := readForwardPos(pos).startOffset(500, false); got != 123 {
		t.Errorf("resume: want 123, got %d", got)
	}
	// tail-only must NOT override a real saved offset.
	if got := readForwardPos(pos).startOffset(500, true); got != 123 {
		t.Errorf("resume with tail-only: want 123, got %d", got)
	}

	// Saved offset past EOF (rotation/truncation): re-read from 0.
	if err := writeForwardPos(pos, forwardPos{999, "15:1234"}); err != nil {
		t.Fatal(err)
	}
	if got := readForwardPos(pos).startOffset(500, false); got != 0 {
		t.Errorf("rotation: want 0, got %d", got)
	}

	// Corrupt sidecar, default: treat as first run -> 0, never silent EOF loss.
	if err := os.WriteFile(pos, []byte("not-a-number"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := readForwardPos(pos).startOffset(500, false); got != 0 {
		t.Errorf("corrupt sidecar default: want 0, got %d", got)
	}
}

// writeForwardPos/readForwardPos must round-trip so restarts resume instead of
// replaying the whole log.
func TestForwardPosRoundTrip(t *testing.T) {
	pos := filepath.Join(t.TempDir(), "rt.hpgpos")
	if got := readForwardPos(pos).offset; got != -1 {
		t.Errorf("absent sidecar: want -1, got %d", got)
	}
	want := forwardPos{4096, "15:1234"}
	if err := writeForwardPos(pos, want); err != nil {
		t.Fatalf("writeForwardPos: %v", err)
	}
	if got := readForwardPos(pos); got != want {
		t.Errorf("round-trip: want %v, got %v", want, got)
	}
	fi, err := os.Stat(pos)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Errorf("offset permissions = %o, want 600", mode)
	}
}

func TestForwardPosAfterInterruptedUpgrade(t *testing.T) {
	pos := filepath.Join(t.TempDir(), "access.log.hpgpos")
	// The old writer used a fixed temporary file with a looser mode.
	if err := os.WriteFile(pos+".tmp", []byte("123"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pos+".tmp", 0o644); err != nil {
		t.Fatal(err)
	}
	want := forwardPos{456, "15:1234"}
	if err := writeForwardPos(pos, want); err != nil {
		t.Fatal(err)
	}
	if got := readForwardPos(pos); got != want {
		t.Fatalf("checkpoint = %v, want %v", got, want)
	}
	fi, err := os.Stat(pos)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Errorf("offset inherited temporary file permissions %o, want 600", mode)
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

func TestForwardLegacyOffsetUpgrade(t *testing.T) {
	for _, tc := range []struct {
		tailOnly, olderBackup bool
	}{
		{false, false},
		{true, false},
		{false, true},
		{true, true},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, "access.log")
		pos := forwardPosPath(dir, path)
		if tc.olderBackup {
			if err := os.WriteFile(path+".1", []byte("old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(path, []byte("ack\nnext\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pos, []byte("4\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if tc.olderBackup {
			// Keep the checkpoint strictly newer even on coarse filesystems.
			later := time.Now().Add(time.Minute)
			if err := os.Chtimes(pos, later, later); err != nil {
				t.Fatal(err)
			}
		}
		tail := &logTail{path: path, posPath: pos, log: testLogger()}
		defer tail.close()
		if err := tail.observe(tc.tailOnly); err != nil {
			t.Fatal(err)
		}
		if got, err := tail.batch(); err != nil || string(got) != "next\n" {
			t.Fatalf("%+v: got %q, %v, want only next record", tc, got, err)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := readForwardPos(pos); got.offset != 4 || got.id != logFileID(fi) {
			t.Fatalf("legacy checkpoint not upgraded in place: %+v", got)
		}
	}
}

func TestForwardLegacyOffsetAfterRotation(t *testing.T) {
	for _, tc := range []struct {
		tailOnly bool
		before   time.Duration
	}{
		{false, time.Minute},
		{true, time.Minute},
		{false, 0},
		{true, 0},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, "access.log")
		pos := forwardPosPath(dir, path)
		if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// The last write predates the checkpoint, even though the rename
		// happened afterwards. Comparing the backup's mtime would skip "new".
		lastWrite := time.Now().Add(-time.Hour)
		if err := os.Chtimes(path, lastWrite, lastWrite); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pos, []byte("4\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, path+".1"); err != nil {
			t.Fatal(err)
		}
		// Exercise both a strictly earlier checkpoint and a coarse-clock tie.
		var backup unix.Stat_t
		if err := unix.Stat(path+".1", &backup); err != nil {
			t.Fatal(err)
		}
		checkpoint := time.Unix(0, backup.Ctim.Nano()).Add(-tc.before)
		if err := os.Chtimes(pos, checkpoint, checkpoint); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("new\nmore\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"new\nmore\n", "more\n"} {
			tail := &logTail{path: path, posPath: pos, log: testLogger()}
			if err := tail.observe(tc.tailOnly); err != nil {
				t.Fatal(err)
			}
			got, err := tail.batch()
			tail.save(4) // Only the first new record was acknowledged.
			tail.close()
			if err != nil || string(got) != want {
				t.Fatalf("%+v: got %q, %v, want %q", tc, got, err, want)
			}
		}
	}
}

func TestForwardRotation(t *testing.T) {
	for _, scenario := range []string{"unlinked", "restart", "missing after restart"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "access.log")
			pos := forwardPosPath(dir, path)
			write := func(data string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			open := func() *logTail {
				tail := &logTail{path: path, posPath: pos, log: testLogger()}
				if err := tail.observe(true); err != nil {
					t.Fatal(err)
				}
				return tail
			}
			check := func(tail *logTail, want string) {
				t.Helper()
				got, err := tail.batch()
				if err != nil || string(got) != want {
					t.Fatalf("got %q, %v; want %q", got, err, want)
				}
			}
			write("one\n")
			tail := open()
			defer func() { tail.close() }()
			check(tail, "")
			write("one\ntwo\npartial")
			check(tail, "two\n")
			if err := os.Rename(path, path+".1"); err != nil {
				t.Fatal(err)
			}
			write("new\nlog\n")
			if scenario != "restart" {
				if err := os.Remove(path + ".1"); err != nil {
					t.Fatal(err)
				}
			}
			if scenario != "unlinked" {
				tail.close()
				tail = open()
			} else if err := tail.observe(true); err != nil {
				t.Fatal(err)
			}
			if scenario != "missing after restart" {
				check(tail, "two\n")
				tail.save(tail.offset + 4)
			}
			check(tail, "new\nlog\n")
			tail.save(8)
			tail.close()
			tail = open()
			check(tail, "")
			write("x\n")
			check(tail, "x\n")
		})
	}
}

func TestForwardRestartWithRelativeLogPath(t *testing.T) {
	t.Chdir(t.TempDir())
	const path = "access.log"
	if err := os.WriteFile(path, []byte("ack\nnext\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeForwardPos(path+".hpgpos", forwardPos{4, logFileID(fi)}); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + "/."} {
		tail := &logTail{path: name, posPath: forwardPosPath("", name), log: testLogger()}
		defer tail.close()
		if err := tail.observe(true); err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if got, err := tail.batch(); err != nil || string(got) != "next\n" {
			t.Fatalf("%q: batch = %q, %v, want unacknowledged record from rotation", name, got, err)
		}
	}
}

func TestForwardRetainedRotations(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		restart, timestamp, expired bool
		count                       int
	}{
		{"between polls", false, false, false, 2},
		{"during restart", true, false, false, 2},
		{"Caddy between polls", false, true, false, 2},
		{"Caddy during restart", true, true, false, 2},
		{"more than eight files", true, false, false, 10},
		{"expired while open", false, false, true, 3},
		{"expired during restart", true, false, true, 10},
		{"Caddy expired during restart", true, true, true, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "access.log")
			newTail := func() *logTail {
				return &logTail{path: path, posPath: forwardPosPath(dir, path), log: testLogger()}
			}
			rotated := func(i int) string {
				if tc.timestamp {
					return filepath.Join(dir, fmt.Sprintf("access-2026-01-02T03-04-05.%03d.log", i))
				}
				return fmt.Sprintf("%s.%d", path, tc.count-i+1)
			}
			write := func(name, data string) {
				t.Helper()
				if err := os.WriteFile(name, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write(rotated(0), "older\n")
			write(path+".backup", "unrelated\n")
			const acknowledged = "0\n" // Offset still fits the next file if the saved inode expires.
			write(path, acknowledged)
			tail := newTail()
			defer func() { tail.close() }()
			if err := tail.observe(true); err != nil {
				t.Fatal(err)
			}
			if tc.restart {
				tail.close()
				tail = newTail()
			}
			write(path, acknowledged+"1\n")
			for i := 1; i <= tc.count; i++ {
				if err := os.Rename(path, rotated(i)); err != nil {
					t.Fatal(err)
				}
				write(path, fmt.Sprintf("%d\n", i+1))
			}
			first := 1
			if tc.expired {
				// Expire both the older backup and the saved inode after
				// creating all newer logs, so its inode cannot be reused.
				for i := 0; i <= 1; i++ {
					if err := os.Remove(rotated(i)); err != nil {
						t.Fatal(err)
					}
				}
				if tc.restart {
					first = 2 // Only a running tail still holds file 1 open.
				}
			}
			for i := first; i <= tc.count+1; i++ {
				if len(tail.files) < 8 {
					if err := tail.observe(true); err != nil {
						t.Fatal(err)
					}
				}
				if len(tail.files) > 8 {
					t.Fatalf("pinned %d files", len(tail.files))
				}
				got, err := tail.batch()
				if want := fmt.Sprintf("%d\n", i); err != nil || string(got) != want {
					t.Fatalf("batch = %q, %v, want %q", got, err, want)
				}
				tail.save(tail.offset + int64(len(got)))
			}
			if got, err := tail.batch(); err != nil || len(got) != 0 {
				t.Fatalf("unexpected replay: %q, %v", got, err)
			}
		})
	}
}

func TestRetainedRotationsAfterSchemeChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	older := filepath.Join(dir, "access-2026-01-02T03-04-05.123.log")
	for i, name := range []string{older, path + ".1"} {
		if err := os.WriteFile(name, []byte("record\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Date(2026, 1, 2, 3, 4+i, 5, 0, time.UTC)
		if err := os.Chtimes(name, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	got, err := retainedRotations(path, "expired")
	if err != nil || len(got) != 2 || got[0].path != older || got[1].path != path+".1" {
		t.Fatalf("want timestamped backup then numbered backup, got %v, %v", got, err)
	}
}

func TestPollInterval(t *testing.T) {
	t.Setenv("HPG_PANEL_URL", "https://panel.example")
	t.Setenv("HPG_NODE_TOKEN", "test")
	t.Setenv("HPG_WG_PRIVATE_KEY", "test")
	t.Setenv("HPG_WG_GATEWAY_IP", "100.96.0.1/16")
	t.Setenv("HPG_TUNNEL_TRANSPORT", "udp")
	for _, raw := range []string{"0", "-1s", "invalid"} {
		t.Setenv("HPG_POLL_INTERVAL", raw)
		if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "HPG_POLL_INTERVAL") {
			t.Errorf("interval %q: %v", raw, err)
		}
	}
	for raw, want := range map[string]time.Duration{"": 30 * time.Second, "250ms": 250 * time.Millisecond} {
		t.Setenv("HPG_POLL_INTERVAL", raw)
		if c, err := loadConfig(); err != nil || c.PollInterval != want {
			t.Errorf("interval %q: %v, %v", raw, c.PollInterval, err)
		}
	}
}
