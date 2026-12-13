package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func TestNodePeerStatsAccounting(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		driver := store.Driver()
		t.Cleanup(func() { store.SetDriver(driver) })
		db, err := store.Open(t.Context(), "sqlite3", sqlitetest.MigratedCopy(t, "stats.db"), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		testNodePeerStatsAccounting(t, db)
	})
	t.Run("mysql", func(t *testing.T) {
		db := openTestDBHandlers(t)
		t.Cleanup(func() { _ = db.Close() })
		testNodePeerStatsAccounting(t, db)
	})
}

func testNodePeerStatsAccounting(t *testing.T, db *sql.DB) {
	t.Helper()
	token := fmt.Sprintf("stats-%d", time.Now().UnixNano())
	insert := func(query string, args ...any) int64 {
		t.Helper()
		res, err := db.Exec(query, args...)
		if err != nil {
			t.Fatal(err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	user := insert("INSERT INTO users (email, password_hash, role) VALUES (?, 'x', 'client')", token+"@example.com")
	t.Cleanup(func() { _, _ = db.Exec("DELETE FROM users WHERE id = ?", user) })
	client := insert("INSERT INTO clients (user_id) VALUES (?)", user)
	t.Cleanup(func() { _, _ = db.Exec("DELETE FROM clients WHERE id = ?", client) })
	group := insert("INSERT INTO node_groups (name) VALUES (?)", token)
	t.Cleanup(func() { _, _ = db.Exec("DELETE FROM node_groups WHERE id = ?", group) })
	node := insert(`INSERT INTO caddy_nodes (name, api_url, node_group_id, agent_token_hash)
		VALUES (?, 'http://127.0.0.1:2019', ?, SHA2(?, 256))`, token, group, token)
	t.Cleanup(func() { _, _ = db.Exec("DELETE FROM caddy_nodes WHERE id = ?", node) })
	peer := insert(`INSERT INTO customer_wg_peer (client_id, node_id, name, pubkey, assigned_ip)
		VALUES (?, ?, 'peer', ?, '100.96.9.5')`, client, node, testPSKValue)
	h := pskTestHandler(db)
	post := func(stats ...nodePeerStat) int {
		t.Helper()
		body, err := json.Marshal(map[string]any{"stats": stats})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/node/wg/stats", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.NodePeerStatsReport(rec, req)
		return rec.Code
	}
	check := func(wantRaw, wantTotal, wantSamples, wantHandshake int64) int64 {
		t.Helper()
		var raw, total, last, handshake, samples, sampled int64
		if err := db.QueryRow(`SELECT prev_rx_bytes, cumulative_rx_bytes, stats_reported_at_us,
			COALESCE(last_handshake_epoch, 0) FROM customer_wg_peer WHERE id = ?`, peer).
			Scan(&raw, &total, &last, &handshake); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(rx_delta), 0)
			FROM customer_wg_peer_usage_sample WHERE peer_id = ?`, peer).Scan(&samples, &sampled); err != nil {
			t.Fatal(err)
		}
		if raw != wantRaw || total != wantTotal || sampled != wantTotal || samples != wantSamples || handshake != wantHandshake {
			t.Fatalf("raw=%d total=%d sampled=%d samples=%d handshake=%d; want %d, %d, %d, %d, %d",
				raw, total, sampled, samples, handshake, wantRaw, wantTotal, wantTotal, wantSamples, wantHandshake)
		}
		return last
	}

	const handshake = 1_700_000_000
	stat := nodePeerStat{Pubkey: testPSKValue, RxBytes: 1000, LastHandshake: handshake}
	if got := post(stat, stat); got != http.StatusBadRequest {
		t.Fatalf("duplicate report got HTTP %d, want 400", got)
	}
	if last := check(0, 0, 0, 0); last != 0 {
		t.Fatalf("duplicate report set timestamp: %d", last)
	}
	if got := post(stat); got != http.StatusNoContent {
		t.Fatalf("unique report got HTTP %d, want 204", got)
	}
	last := check(1000, 1000, 1, handshake)

	// Two handlers use the same database and must account an identical
	// counter advance only once, regardless of transaction order.
	stat.RxBytes = 2000
	stat.LastHandshake = 0
	start := make(chan struct{})
	errs := make(chan error, 2)
	for i := int64(1); i <= 2; i++ {
		replica := pskTestHandler(db)
		go func(now int64) {
			<-start
			errs <- replica.accountPeerStats(context.Background(), db, node, []nodePeerStat{stat}, now)
		}(last + i)
	}
	close(start)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	last = check(2000, 2000, 2, handshake)

	// A stale reset may not move the baseline or the high-water timestamp.
	stat.RxBytes = 100
	for _, now := range []int64{last, last - 1} {
		if err := h.accountPeerStats(t.Context(), db, node, []nodePeerStat{stat}, now); err != nil {
			t.Fatal(err)
		}
		if got := check(2000, 2000, 2, handshake); got != last {
			t.Fatalf("stale report moved timestamp to %d, want %d", got, last)
		}
	}

	// Real resets still count, capped to the elapsed interval even at subsecond
	// resolution. First raise the raw baseline without exceeding the budget.
	stat.RxBytes = 40_000
	if err := h.accountPeerStats(t.Context(), db, node, []nodePeerStat{stat}, last+4); err != nil {
		t.Fatal(err)
	}
	check(40_000, 40_000, 3, handshake)
	stat.RxBytes = 30_000
	if err := h.accountPeerStats(t.Context(), db, node, []nodePeerStat{stat}, last+5); err != nil {
		t.Fatal(err)
	}
	check(30_000, 52_500, 4, handshake)
}
