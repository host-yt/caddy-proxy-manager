package handlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// validBootstrapToken is the last gate before a token is interpolated into a
// root shell script (renderInstallScript). A length-only check let a 192-char
// $(...) payload through to RCE - the charset must be locked to hex.
func TestValidBootstrapToken(t *testing.T) {
	hex192 := func(fill byte) string {
		b := make([]byte, 192)
		for i := range b {
			b[i] = fill
		}
		return string(b)
	}

	cases := []struct {
		name  string
		token string
		want  bool
	}{
		{name: "valid hex 192", token: hex192('a'), want: true},
		{name: "valid hex digits", token: hex192('0'), want: true},
		{name: "too short", token: hex192('a')[:191], want: false},
		{name: "too long", token: hex192('a') + "a", want: false},
		{name: "empty", token: "", want: false},
		{
			name:  "command substitution payload",
			token: "$(id)" + hex192('a')[5:],
			want:  false,
		},
		{
			name:  "backtick payload",
			token: "`id`" + hex192('a')[4:],
			want:  false,
		},
		{
			name:  "uppercase hex rejected",
			token: "A" + hex192('a')[1:],
			want:  false,
		},
		{
			name:  "semicolon injection",
			token: hex192('a')[:191] + ";",
			want:  false,
		},
		{
			name:  "space injection",
			token: hex192('a')[:191] + " ",
			want:  false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := validBootstrapToken(c.token); got != c.want {
				t.Errorf("validBootstrapToken(%q) = %v, want %v", c.token, got, c.want)
			}
		})
	}
}

// The query string is never a token channel: URLs end up in access logs.
func TestBootstrapTokenChannels(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/wg/status?token=q", nil)
	if got := bootstrapToken(r); got != "" {
		t.Fatalf("query token accepted: %q", got)
	}
	r.Header.Set("Authorization", "Bearer h")
	if got := bootstrapToken(r); got != "h" {
		t.Fatalf("header token = %q", got)
	}
	r = httptest.NewRequest(http.MethodPost, "/api/wg/bootstrap?token=q", strings.NewReader("token=f"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if got := bootstrapToken(r); got != "f" {
		t.Fatalf("form token = %q", got)
	}
}

func TestPeerStatusBootstrapExpiry(t *testing.T) {
	db := mtlsTLSEditDB(t)
	if _, err := db.Exec(`INSERT INTO customer_wg_peer (id, client_id, node_id, name, assigned_ip, status, last_handshake_at)
		VALUES (9, 1, 1, 'p', '100.96.0.9', 'active', '2026-06-24 10:00:00')`); err != nil {
		t.Fatalf("seed peer: %v", err)
	}
	token := strings.Repeat("a", 192)
	if _, err := db.Exec(`INSERT INTO customer_wg_bootstrap (token, peer_id, expires_at)
		VALUES (?, 9, `+store.DateAdd(1, "HOUR")+`)`, token); err != nil {
		t.Fatalf("seed token: %v", err)
	}

	h := &WGBootstrapHandler{DB: func() *sql.DB { return db }}
	expectStatus := func(wantCode int, wantBody string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/wg/status", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.PeerStatus(rec, req)
		if rec.Code != wantCode || rec.Body.String() != wantBody {
			t.Fatalf("status = %d, body = %q; want %d, %q", rec.Code, rec.Body.String(), wantCode, wantBody)
		}
	}

	const peerStatus = `{"status":"active","last_handshake":"2026-06-24T10:00:00Z"}`
	expectStatus(http.StatusOK, peerStatus)
	if _, err := db.Exec(`UPDATE customer_wg_bootstrap SET consumed_at = NOW() WHERE token = ?`, token); err != nil {
		t.Fatalf("mark token consumed: %v", err)
	}
	expectStatus(http.StatusOK, peerStatus)
	if _, err := db.Exec(`UPDATE customer_wg_bootstrap SET expires_at = `+store.DateSub(1, "HOUR")+`
		WHERE token = ?`, token); err != nil {
		t.Fatalf("expire token: %v", err)
	}
	expectStatus(http.StatusNotFound, "unknown token\n")
}
