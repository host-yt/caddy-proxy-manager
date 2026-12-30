package handlers

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

func TestPasswordChallengeForNonDiscoverableKey(t *testing.T) {
	rdb := portalTestRedis(t)
	h, db := registerTestHandlers(t, "passkey-password.db")
	h.State = newLoginCSRFHandlers(t, "p").State
	h.RDB = rdb
	h.Sessions = auth.NewSessionManager(rdb, "hpg_session", true, "lax", time.Minute)
	h.Sessions.SetEpochSource(db)
	h.Admin2FARequired = func() (bool, error) { return true, nil }
	wa, err := auth.NewWebAuthn("https://panel.example", "Panel")
	if err != nil {
		t.Fatal(err)
	}
	h.Passkeys = &PasskeyHandlers{DB: h.DB, RDB: rdb, Sessions: h.Sessions, Logger: h.Logger, WA: wa, Auth: h}

	const email, password = "owner@example.com", "staff-password"
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, role)
		VALUES (7, ?, ?, 'admin'), (8, 'other@example.com', 'unused', 'admin')`, email, hash)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// COSE OKP key with EdDSA, Ed25519 and a 32-byte public coordinate.
	cose := append([]byte{0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32}, pub...)
	id, other := []byte("legacy-key"), []byte("other-key")
	packageExec(t, db, `INSERT INTO webauthn_credentials (user_id, credential_id, public_key, user_present, user_verified)
		VALUES (7, ?, ?, 1, 1), (8, ?, ?, 1, 1)`, id, cose, other, cose)

	wrong := submitPanelPassword(h, email, "wrong")
	if wrong.Code != http.StatusUnauthorized || cookieNamed(wrong, "hpg_wa_login") != nil ||
		strings.Contains(wrong.Body.String(), base64.RawURLEncoding.EncodeToString(id)) {
		t.Fatal("bad password exposed an account challenge")
	}
	anonymous := httptest.NewRecorder()
	h.Passkeys.LoginBegin(anonymous, httptest.NewRequest(http.MethodPost, "/auth/passkey/login/begin?email="+email, nil))
	if anonymous.Code != http.StatusOK || strings.Contains(anonymous.Body.String(), base64.RawURLEncoding.EncodeToString(id)) {
		t.Fatal("anonymous sign-in should still use discoverable credentials")
	}
	begin := func() (*http.Cookie, string) {
		t.Helper()
		rec := submitPanelPassword(h, email, password)
		ticket := cookieNamed(rec, "hpg_wa_login")
		if rec.Code != http.StatusForbidden || ticket == nil || !ticket.HttpOnly || !ticket.Secure ||
			cookieNamed(rec, "hpg_session") != nil || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected only a protected challenge, status %d", rec.Code)
		}
		_, js, ok := strings.Cut(rec.Body.String(), "Promise.resolve(")
		if !ok || strings.Contains(js, "/auth/passkey/login/begin") {
			t.Fatal("page did not use the account challenge")
		}
		var opts struct {
			PublicKey struct {
				Challenge        string
				UserVerification string
				AllowCredentials []struct{ ID string }
			}
		}
		if err := json.NewDecoder(strings.NewReader(js)).Decode(&opts); err != nil {
			t.Fatal(err)
		}
		pk := opts.PublicKey
		if pk.Challenge == "" || pk.UserVerification != "required" || len(pk.AllowCredentials) != 1 ||
			pk.AllowCredentials[0].ID != base64.RawURLEncoding.EncodeToString(id) {
			t.Fatalf("wrong assertion options: %+v", pk)
		}
		return ticket, pk.Challenge
	}
	finish := func(ticket *http.Cookie, challenge string, credentialID []byte, flags byte) *httptest.ResponseRecorder {
		t.Helper()
		body := legacyKeyAssertion(t, key, challenge, credentialID, flags)
		req := httptest.NewRequest(http.MethodPost, "https://panel.example/auth/passkey/login/finish", bytes.NewReader(body))
		req.AddCookie(ticket)
		rec := httptest.NewRecorder()
		h.Passkeys.LoginFinish(rec, req)
		return rec
	}
	const present, verified = 0x01, 0x04
	ticket, challenge := begin()
	if rec := finish(ticket, challenge, other, present|verified); rec.Code != http.StatusUnauthorized {
		t.Fatalf("another account's key: %d", rec.Code)
	}
	ticket, challenge = begin()
	if rec := finish(ticket, challenge, id, present); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no user verification: %d", rec.Code)
	}
	ticket, challenge = begin()
	packageExec(t, db, "UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = 7")
	if rec := finish(ticket, challenge, id, present|verified); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale password: %d", rec.Code)
	}
	ticket, challenge = begin()
	packageExec(t, db, "UPDATE users SET trust_generation = trust_generation + 1 WHERE id = 7")
	if rec := finish(ticket, challenge, id, present|verified); rec.Code != http.StatusUnauthorized {
		t.Fatalf("changed factors: %d", rec.Code)
	}
	ticket, challenge = begin()
	rec := finish(ticket, challenge, id, present|verified)
	session := cookieNamed(rec, "hpg_session")
	if rec.Code != http.StatusOK || session == nil {
		t.Fatalf("legacy key: %d %s", rec.Code, rec.Body.String())
	}
	req := httptest.NewRequest(http.MethodGet, "https://panel.example/admin", nil)
	req.AddCookie(session)
	if s, err := h.Sessions.Load(t.Context(), req); err != nil || s == nil || s.UserID != 7 {
		t.Fatalf("wrong session after passkey login: %v", err)
	}
	if rec := finish(ticket, challenge, id, present|verified); rec.Code != http.StatusBadRequest {
		t.Fatalf("reused challenge: %d", rec.Code)
	}
}

// Model an authenticator without a counter or a resident user handle.
func legacyKeyAssertion(t *testing.T, key ed25519.PrivateKey, challenge string, id []byte, flags byte) []byte {
	t.Helper()
	client, err := json.Marshal(map[string]string{
		"type": "webauthn.get", "challenge": challenge, "origin": "https://panel.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte("panel.example"))
	data := append(rp[:], flags, 0, 0, 0, 0)
	digest := sha256.Sum256(client)
	sig := ed25519.Sign(key, append(data, digest[:]...))
	encode := base64.RawURLEncoding.EncodeToString
	body, err := json.Marshal(map[string]any{
		"id": encode(id), "rawId": encode(id), "type": "public-key",
		"response": map[string]any{
			"authenticatorData": encode(data), "clientDataJSON": encode(client),
			"signature": encode(sig), "userHandle": nil,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}
