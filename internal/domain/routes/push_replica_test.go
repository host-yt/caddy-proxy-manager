package routes

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Cross-replica variant of TestPushNodeConfig_NoStaleSnapshotOverwrite: the
// newer change is committed by ANOTHER replica, so this replica's in-memory
// generation never moves. Only the shared marker seq records it; the push must
// still not finish on its stale snapshot.
func TestPushNodeConfig_NoStaleSnapshotAcrossReplicas(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()

	var (
		mu       sync.Mutex
		loads    [][]string
		firstHit = make(chan struct{})
		release  = make(chan struct{})
		hits     int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/load" {
			w.WriteHeader(http.StatusOK)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		hits++
		n := hits
		loads = append(loads, hostsInConfig(string(body)))
		mu.Unlock()
		if n == 1 {
			close(firstHit)
			<-release
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	nodeID := seedNodeAndRoute(t, db, srv.URL, "first.example")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := &Service{DB: db, Logger: logger}
	other := &Service{DB: db, Logger: logger} // a second panel replica
	if err := svc.markPushPending(ctx, db, nodeID); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- svc.pushNodeConfig(ctx, nodeID) }()

	<-firstHit
	addRoute(t, db, nodeID, "second.example")
	if err := other.markPushPending(ctx, db, nodeID); err != nil {
		t.Fatal(err)
	}
	close(release)

	if err := <-done; err != nil {
		t.Fatalf("pushNodeConfig: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(loads) < 2 {
		t.Fatalf("only %d /load call(s); the other replica's change was overwritten: %v", len(loads), loads)
	}
	if last := loads[len(loads)-1]; !contains(last, "second.example") || !contains(last, "first.example") {
		t.Errorf("last /load hosts = %v, want both routes", last)
	}
}
