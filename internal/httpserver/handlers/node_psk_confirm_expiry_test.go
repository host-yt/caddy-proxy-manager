package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/wireguard"
)

// A confirm that committed but whose response was lost is retried by the
// script. If the token expired in between, the retry must still read as
// "committed" - a 404 there makes the node roll back to the old key while
// the panel keeps the new one. A key that was never confirmed still expires.
func TestPSKConfirmRetryAfterExpiryReportsCommit(t *testing.T) {
	db := mtlsTLSEditDB(t)
	enc := pskTestEnc(t)
	oldPSK, _ := wireguard.GeneratePresharedKey()
	committed, token := seedPSKNode(t, db, enc, oldPSK, store.DateAddMinutes(30))
	_, staleToken := seedPSKNode(t, db, enc, oldPSK, store.DateSub(1, "MINUTE"))
	h := newPSKHandler(t, db, enc, func(context.Context) error { return nil })
	confirm := func(tok string) int {
		rec := httptest.NewRecorder()
		h.Confirm(rec, pskConfirmReq(tok))
		return rec.Code
	}

	if got := confirm(token); got != http.StatusNoContent {
		t.Fatalf("first confirm: %d, want 204", got)
	}
	if _, err := db.Exec(`UPDATE caddy_nodes SET wg_psk_token_expires = `+store.DateSub(1, "MINUTE")+` WHERE id = ?`, committed); err != nil {
		t.Fatal(err)
	}
	if got := confirm(token); got != http.StatusNoContent {
		t.Fatalf("retry after expiry of a committed key: %d, want 204", got)
	}
	if got := confirm(staleToken); got != http.StatusNotFound {
		t.Fatalf("expired, never confirmed key: %d, want 404", got)
	}
}
