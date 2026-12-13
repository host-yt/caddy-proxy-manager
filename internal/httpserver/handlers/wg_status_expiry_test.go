package handlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// The status poll keeps working after the config download consumed the token,
// but not past the token's expiry: a stale link must not keep reporting the
// tunnel's live handshake times.
func TestPeerStatusRefusesExpiredBootstrapToken(t *testing.T) {
	db := mtlsTLSEditDB(t)
	if _, err := db.Exec(`INSERT INTO customer_wg_peer (id, client_id, node_id, name, assigned_ip, status)
		VALUES (9, 1, 1, 'p', '100.96.0.9', 'active')`); err != nil {
		t.Fatalf("seed peer: %v", err)
	}
	token := strings.Repeat("a", 192)
	if _, err := db.Exec(`INSERT INTO customer_wg_bootstrap (token, peer_id, expires_at, consumed_at)
		VALUES (?, 9, `+store.DateAdd(1, "HOUR")+`, `+store.Now()+`)`, token); err != nil {
		t.Fatalf("seed token: %v", err)
	}
	h := &WGBootstrapHandler{DB: func() *sql.DB { return db }}
	poll := func() int {
		req := httptest.NewRequest(http.MethodGet, "/api/wg/status", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.PeerStatus(rec, req)
		return rec.Code
	}
	if got := poll(); got != http.StatusOK {
		t.Fatalf("consumed, unexpired token: status %d, want 200", got)
	}
	if _, err := db.Exec(`UPDATE customer_wg_bootstrap SET expires_at = `+store.DateSub(1, "MINUTE")+` WHERE token = ?`, token); err != nil {
		t.Fatal(err)
	}
	if got := poll(); got != http.StatusNotFound {
		t.Fatalf("expired token: status %d, want 404", got)
	}
}
