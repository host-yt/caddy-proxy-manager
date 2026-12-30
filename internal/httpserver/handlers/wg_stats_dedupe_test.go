package handlers

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A second report at the same instant has no new elapsed time, so it earns no
// new allowance - it used to fall back to the one-hour first-report window.
func TestBandwidthCeilingNoAllowanceWithoutElapsedTime(t *testing.T) {
	now := time.Now()
	if got := bandwidthCeiling(time.Time{}, now); got != int64(bandwidthFirstReportWindow.Seconds()*maxLinkBytesPerSec) {
		t.Fatalf("first report ceiling = %d, want the first-report window", got)
	}
	if got := bandwidthCeiling(now, now); got != 0 {
		t.Fatalf("same-instant ceiling = %d, want 0", got)
	}
	if got := bandwidthCeiling(now, now.Add(-time.Second)); got != 0 {
		t.Fatalf("earlier-timestamp ceiling = %d, want 0", got)
	}
	if got := bandwidthCeiling(now, now.Add(2*time.Second)); got != 2*maxLinkBytesPerSec {
		t.Fatalf("2s later ceiling = %d, want %d", got, 2*maxLinkBytesPerSec)
	}
}

// Repeating a peer's key in one report must not account its delta twice.
func TestNodePeerStatsReportCountsDuplicatePeerOnce(t *testing.T) {
	db := mtlsTLSEditDB(t)
	const token = "stats-dedupe-node-token"
	pub := strings.Repeat("Q", 43) + "="
	for _, s := range []string{
		`UPDATE caddy_nodes SET agent_token_hash = SHA2('` + token + `', 256) WHERE id = 1`,
		`INSERT INTO customer_wg_peer (client_id, node_id, name, pubkey, assigned_ip, status)
		   VALUES (1, 1, 'p', '` + pub + `', '100.96.9.6', 'active')`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("seed %q: %v", s, err)
		}
	}
	h := pskTestHandler(db)
	entry := `{"pubkey":"` + pub + `","last_handshake":1700000000,"rx_bytes":1000,"tx_bytes":1000}`
	req := httptest.NewRequest(http.MethodPost, "/api/node/wg/stats",
		strings.NewReader(`{"stats":[`+entry+`,`+entry+`,`+entry+`]}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.NodePeerStatsReport(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var samples int
	if err := db.QueryRow(`SELECT COUNT(*) FROM customer_wg_peer_usage_sample WHERE node_id = 1`).Scan(&samples); err != nil {
		t.Fatal(err)
	}
	if samples != 1 {
		t.Fatalf("usage samples = %d, want 1 (duplicate keys counted again)", samples)
	}
	// The counter UPDATE itself must land on this dialect (it once used
	// FROM_UNIXTIME, which SQLite lacks, and the error was dropped).
	var cum int64
	var hs sql.NullTime
	if err := db.QueryRow(`SELECT cumulative_rx_bytes, last_handshake_at FROM customer_wg_peer WHERE pubkey = ?`, pub).Scan(&cum, &hs); err != nil {
		t.Fatal(err)
	}
	if cum != 1000 || !hs.Valid || hs.Time.Unix() != 1700000000 {
		t.Fatalf("cumulative_rx=%d handshake=%v, want 1000 and 1700000000", cum, hs)
	}
}

func TestStatsBaselineAdvancedByAnotherReplica(t *testing.T) {
	db := mtlsTLSEditDB(t)
	pub := strings.Repeat("R", 43) + "="
	packageExec(t, db, "UPDATE caddy_nodes SET agent_token_hash=SHA2('stats-node',256) WHERE id=1")
	packageExec(t, db, `INSERT INTO customer_wg_peer (client_id,node_id,name,pubkey,assigned_ip)
		VALUES (1,1,'p',?,'100.96.9.6')`, pub)
	setMTLSSQLHook(t, func(exec func(string) error, q string) error {
		if strings.Contains(q, "UPDATE customer_wg_peer") {
			return exec("UPDATE customer_wg_peer SET prev_rx_bytes=123, cumulative_rx_bytes=123")
		}
		return nil
	})
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"stats":[{"pubkey":"`+pub+`","rx_bytes":123}]}`))
	req.Header.Set("Authorization", "Bearer stats-node")
	rec := httptest.NewRecorder()
	pskTestHandler(db).NodePeerStatsReport(rec, req)
	var cumulative, samples int
	err := db.QueryRow(`SELECT cumulative_rx_bytes,(SELECT COUNT(*) FROM customer_wg_peer_usage_sample)
		FROM customer_wg_peer WHERE pubkey=?`, pub).Scan(&cumulative, &samples)
	if rec.Code != http.StatusNoContent || err != nil || cumulative != 123 || samples != 0 {
		t.Fatalf("status=%d cumulative=%d samples=%d err=%v", rec.Code, cumulative, samples, err)
	}
}

func TestNodePeerStatsReportIgnoresUnknownPubkeys(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := pskTestHandler(db)
	pub := strings.Repeat("K", 43) + "="
	if _, err := db.Exec(`UPDATE caddy_nodes SET agent_token_hash=SHA2('stats-node', 256) WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO customer_wg_peer (client_id, node_id, name, pubkey, assigned_ip)
		VALUES (1, 1, 'peer', ?, '100.96.0.2')`, pub); err != nil {
		t.Fatal(err)
	}
	var updates int
	failLoad := true
	setMTLSSQLHook(t, func(_ func(string) error, q string) error {
		if failLoad && strings.Contains(q, "SELECT pubkey, id, prev_rx_bytes") {
			return errors.New("peer counters unavailable")
		}
		if strings.Contains(q, "UPDATE customer_wg_peer") {
			updates++
		}
		return nil
	})
	var body strings.Builder
	body.WriteString(`{"stats":[`)
	for i := range 1000 {
		fmt.Fprintf(&body, `{"pubkey":"%044d"},`, i)
	}
	fmt.Fprintf(&body, `{"pubkey":"%s","rx_bytes":123}]}`, pub)
	post := func(want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/node/wg/stats", strings.NewReader(body.String()))
		req.Header.Set("Authorization", "Bearer stats-node")
		rec := httptest.NewRecorder()
		h.NodePeerStatsReport(rec, req)
		if rec.Code != want {
			t.Fatalf("status=%d want=%d body=%s", rec.Code, want, rec.Body.String())
		}
	}
	post(http.StatusServiceUnavailable)
	failLoad = false
	post(http.StatusNoContent)
	state, ok := h.statsByNode.Load(int64(1))
	if !ok {
		t.Fatal("missing node stats")
	}
	last := state.(*nodeStats).last
	if updates != 1 || len(last) != 1 || last[pub].IsZero() {
		t.Fatalf("updates=%d timestamps=%d, want one known peer", updates, len(last))
	}
	var rx int64
	if err := db.QueryRow("SELECT cumulative_rx_bytes FROM customer_wg_peer WHERE pubkey=?", pub).Scan(&rx); err != nil || rx != 123 {
		t.Fatalf("rx=%d err=%v", rx, err)
	}
	if _, err := db.Exec("DELETE FROM customer_wg_peer WHERE pubkey=?", pub); err != nil {
		t.Fatal(err)
	}
	post(http.StatusNoContent)
	if len(last) != 0 || updates != 1 {
		t.Fatal("deleted peer still tracked")
	}
}
