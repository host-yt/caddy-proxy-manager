package handlers

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func askStatus(h *AskHandler, domain, peer string) int {
	r := httptest.NewRequest(http.MethodGet, "/internal/ask?domain="+domain, nil)
	r.RemoteAddr = peer + ":3210"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestAskBudgetPreservesKnownNames(t *testing.T) {
	rdb := portalTestRedis(t)
	db := portalVerifyDB(t)
	base := fmt.Sprintf("ask-%d.example", time.Now().UnixNano())
	alias, tunnel, removed := "alias."+base, "tunnel."+base, "removed."+base
	if _, err := db.Exec("UPDATE routes SET domain = ?, aliases_verified = ? WHERE id = 10", base, alias+", "+removed); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE caddy_nodes SET tunnel_transport = 'wss', tunnel_wstunnel_port = 8081, tunnel_endpoint = ?", tunnel+":443"); err != nil {
		t.Fatal(err)
	}
	h := &AskHandler{DB: func() *sql.DB { return db }, RDB: rdb, PerIPPerMin: 2, Logger: slog.Default()}
	const node, other = "10.66.0.202", "192.0.2.202"
	ctx := context.Background()
	keys := []string{"hpg:ask:rl:" + node, "hpg:ask:rl:" + other}
	if err := rdb.Del(ctx, keys...).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Del(ctx, keys...).Err() })
	check := func(peer, domain string, want int) {
		t.Helper()
		keys = append(keys, "hpg:ask:dec:"+domain)
		if got := askStatus(h, domain, peer); got != want {
			t.Fatalf("%s asking for %s: got %d, want %d", peer, domain, got, want)
		}
	}
	for _, peer := range []string{node, other} {
		for i, want := range []int{403, 403, 429, 429} {
			check(peer, fmt.Sprintf("unknown-%d-%s.%s", i, peer, base), want)
		}
	}
	before, err := rdb.Get(ctx, keys[0]).Int()
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		check(node, base, 200)
		check(node, "unknown-0-"+node+"."+base, 403)
	}
	if after, err := rdb.Get(ctx, keys[0]).Int(); err != nil || after != before+1 {
		t.Fatalf("only the uncached primary should count: counter from %d to %d: %v", before, after, err)
	}
	check(node, alias, 200)
	check(node, tunnel, 200)
	if _, err := db.Exec("UPDATE routes SET aliases_verified = ? WHERE id = 10", alias); err != nil {
		t.Fatal(err)
	}
	// A cached candidate still needs current proof.
	h.fallback.until = time.Now().Add(time.Minute)
	check(node, removed, 403)

	// A temporary database error must not persist as a negative decision.
	empty, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	retry := "retry." + base
	h.DB = func() *sql.DB { return empty }
	check(node, retry, 403)
	check(node, retry, 403)
	if n, err := rdb.Exists(ctx, "hpg:ask:dec:"+retry).Result(); err != nil || n != 0 {
		t.Fatalf("snapshot error cached as a decision: %d, %v", n, err)
	}
	h.DB = func() *sql.DB { return db }
	if _, err := db.Exec("UPDATE routes SET domain = ? WHERE id = 10", retry); err != nil {
		t.Fatal(err)
	}
	check(node, retry, 200)

	// A warm snapshot can reject an unknown name even with SQL unavailable.
	h.fallback.until = time.Now().Add(time.Minute)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	check(node, "no-sql."+base, 429)
}

func TestAskFallbackWithoutRedis(t *testing.T) {
	db := portalVerifyDB(t)
	h := &AskHandler{DB: func() *sql.DB { return db }, PerIPPerMin: 1}
	if _, err := db.Exec("UPDATE routes SET aliases_verified = 'one.example, two.example' WHERE id = 10"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"app.example": true, "two.example": true, "unknown.example": false} {
		if got, err := h.fallbackCandidate(t.Context(), db, name); err != nil || got != want {
			t.Fatalf("candidate %s: got %t, %v, want %t", name, got, err, want)
		}
	}
	if got := askStatus(h, "two.example", "192.0.2.1"); got != 200 {
		t.Fatalf("without Redis: got %d, want 200", got)
	}
	if _, err := db.Exec("UPDATE routes SET aliases_verified = NULL WHERE id = 10"); err != nil {
		t.Fatal(err)
	}
	if got := askStatus(h, "two.example", "192.0.2.1"); got != 403 {
		t.Fatalf("removed proof: got %d, want 403", got)
	}
}

func TestAskSnapshotRefresh(t *testing.T) {
	db := portalVerifyDB(t)
	h := &AskHandler{}
	if _, err := db.Exec("UPDATE routes SET domain = 'unverified.example', domain_verified = 0 WHERE id = 11"); err != nil {
		t.Fatal(err)
	}
	// The first request's cancellation must not abort the shared scan.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := h.fallbackCandidate(ctx, db, "app.example"); err != nil || !got {
		t.Fatalf("initial snapshot: %t, %v", got, err)
	}
	if got, err := h.fallbackCandidate(t.Context(), db, "unverified.example"); err != nil || got {
		t.Fatalf("unverified primary: %t, %v", got, err)
	}

	// Hold the only connection so the next refresh waits for the pool.
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(t.Context(), "UPDATE routes SET domain = 'new.example' WHERE id = 10"); err != nil {
		t.Fatal(err)
	}
	h.fallback.until = time.Time{}
	waits := db.Stats().WaitCount
	done := make(chan bool, 1)
	go func() {
		got, err := h.fallbackCandidate(t.Context(), db, "new.example")
		done <- err == nil && got
	}()
	for db.Stats().WaitCount == waits {
		select {
		case <-done:
			t.Fatal("refresh did not wait for the connection")
		case <-time.After(time.Millisecond):
		}
	}
	if got, err := h.fallbackCandidate(t.Context(), db, "app.example"); err != nil || !got {
		t.Fatalf("previous snapshot during refresh: %t, %v", got, err)
	}
	conn.Close()
	if !<-done {
		t.Fatal("refresh did not publish the updated primary")
	}

	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	h.fallback.until = time.Time{}
	if got, err := h.fallbackCandidate(t.Context(), db, "new.example"); err != nil || !got {
		t.Fatalf("previous snapshot after failed refresh: %t, %v", got, err)
	}
	if h.fallback.err == nil || time.Until(h.fallback.until) < time.Second {
		t.Fatal("failed refresh did not back off")
	}
}

func TestAskSnapshotColdFailure(t *testing.T) {
	db := portalVerifyDB(t)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	h := &AskHandler{}
	if got, err := h.fallbackCandidate(t.Context(), db, "app.example"); got || err == nil || err == errAskLimited {
		t.Fatalf("expected a database error on cold load, got %t, %v", got, err)
	}
	retryAt := h.fallback.until
	if got, err := h.fallbackCandidate(t.Context(), db, "other.example"); got || err == nil || err == errAskLimited {
		t.Fatalf("expected the load error during backoff, got %t, %v", got, err)
	}
	if !retryAt.After(time.Now()) || !h.fallback.until.Equal(retryAt) {
		t.Fatal("cold load retried during backoff")
	}
}
