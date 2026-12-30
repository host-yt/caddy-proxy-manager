package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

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
	var mu sync.Mutex
	var seen []peerStat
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
		mu.Lock()
		seen = append(seen, report.Stats...)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	ok := true
	hh := forwardHealth{PSKSupported: &ok}
	c := config{PanelURL: srv.URL}
	if err := sendStats(t.Context(), c, hh, stats); err != nil {
		t.Fatal(err)
	}
	if err := sendStats(t.Context(), c, hh, nil); err == nil {
		t.Fatal("ignored failed diagnostics report")
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(seen, stats) {
		t.Fatalf("expected %d peers in order, got %d", len(stats), len(seen))
	}
}
