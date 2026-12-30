package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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

func TestAccessRetryAcrossAppendAndRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	if err := os.WriteFile(path, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	want := []string{"first\n", "first\n", "next\n", "next\n", "other\nnext\n"}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := int(calls.Add(1))
		if n > len(want) || string(body) != want[n-1] {
			t.Errorf("unexpected batch %d: %q", n, body)
			cancel()
			return
		}
		if n == 1 || n == 3 {
			data := "first\nnext\n"
			if n == 3 {
				if err := os.Rename(path, path+".old"); err != nil {
					t.Error(err)
				}
				data = want[4]
			}
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Error(err)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		if n == len(want) {
			cancel()
		}
	}))
	defer srv.Close()
	forwardAccessLogs(ctx, testLogger(), config{PanelURL: srv.URL, AccessLogPath: path, StateDir: dir})
	if int(calls.Load()) != len(want) {
		t.Fatalf("got %d batches, want %d", calls.Load(), len(want))
	}

	// Both pending and acknowledged offsets must stay with the original file.
	old, err := os.Stat(path + ".old")
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	pos := forwardPosPath(dir, path)
	for _, end := range []int64{11, 0} {
		p := accessPosition{identity: accessFileID(old), start: 6, end: end}
		if err := p.write(pos); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(pos); err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("private position file: %v, %v", fi, err)
		}
		if a, b := readAccessPosition(pos).offsets(pos, old, false); a != 6 || b != end {
			t.Fatalf("same file: %d..%d", a, b)
		}
		if a, b := readAccessPosition(pos).offsets(pos, replacement, true); a != 0 || b != 0 {
			t.Fatalf("replacement inherited %d..%d", a, b)
		}
	}
}

func TestAccessRetryAfterRotationAndRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	const pending = "first\nsecond\n"
	const replacement = "replacement file\n"
	if err := os.WriteFile(path, []byte(pending), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	first, stop := context.WithCancel(ctx)
	defer stop()
	want := []string{pending, pending, replacement}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := int(calls.Add(1))
		if n > len(want) || string(body) != want[n-1] {
			t.Errorf("batch %d: %q", n, body)
			cancel()
			return
		}
		switch n {
		case 1:
			if err := os.Rename(path, path+".old"); err != nil {
				t.Error(err)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			stop()
		case 2:
			// The retry must not depend on a replacement file existing yet.
			if err := os.WriteFile(path, []byte(replacement), 0o600); err != nil {
				t.Error(err)
			}
			w.WriteHeader(http.StatusNoContent)
		case 3:
			cancel()
		}
	}))
	defer srv.Close()
	c := config{PanelURL: srv.URL, AccessLogPath: path, StateDir: dir}
	forwardAccessLogs(first, testLogger(), c)
	pos := forwardPosPath(dir, path)
	if p := readAccessPosition(pos); string(p.batch) != pending {
		t.Fatalf("pending payload after shutdown = %q", p.batch)
	}
	c.ForwardTailOnly = true
	forwardAccessLogs(ctx, testLogger(), c)
	if calls.Load() != 3 {
		t.Fatalf("got %d posts, want failure, retry and replacement", calls.Load())
	}
}

func TestStatsPollCannotOvertakePendingChunks(t *testing.T) {
	fakeWG(t, "interface\n"+strings.Repeat(dumpLine(testPub, "(none)"), 257))
	var calls atomic.Int32
	var c config
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			// A second poll fires before the first chunk is acknowledged.
			reportStats(r.Context(), testLogger(), c)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	c = config{PanelURL: "http://" + srv.Listener.Addr().String(), Interface: "wg-test"}
	srv.Start()
	defer srv.Close()
	reportStats(t.Context(), testLogger(), c)
	if got := calls.Load(); got != 2 {
		t.Fatalf("got %d chunks, want one two-chunk snapshot", got)
	}
}

func TestStatsReportChunksAndStatus(t *testing.T) {
	stats := make([]peerStat, 800)
	for i := range stats {
		stats[i] = peerStat{Pubkey: fmt.Sprintf("%044d", i), Endpoint: strings.Repeat("&", 64)}
	}
	seen := make(chan []peerStat, 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report struct {
			Stats []peerStat
			Node  forwardHealth
		}
		if r.ContentLength > 64<<10 || json.NewDecoder(r.Body).Decode(&report) != nil || report.Node.PSKSupported == nil {
			t.Error("invalid stats chunk")
		}
		if len(report.Stats) == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		seen <- report.Stats
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	ok := true
	hh := forwardHealth{PSKSupported: &ok}
	c := config{PanelURL: srv.URL}
	if err := sendStats(t.Context(), c, hh, stats); err != nil {
		t.Fatal(err)
	}
	close(seen)
	total := 0
	for chunk := range seen {
		for _, stat := range chunk {
			if stat != stats[total] {
				t.Fatalf("unexpected peer at %d", total)
			}
			total++
		}
	}
	if total != len(stats) || sendStats(t.Context(), c, hh, nil) == nil {
		t.Fatalf("peers=%d or ignored failed diagnostics", total)
	}
}
