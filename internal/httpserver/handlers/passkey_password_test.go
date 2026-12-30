package handlers

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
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
	key, cose := newLegacyKey(t)
	id, other := []byte("legacy-key"), []byte("other-key")
	// With no attestation, registration still supplies a 16-byte zero AAGUID.
	packageExec(t, db, `INSERT INTO webauthn_credentials
		(user_id, credential_id, public_key, attestation_type, aaguid, user_present, user_verified)
		VALUES (7, ?, ?, 'none', zeroblob(16), 1, 1), (8, ?, ?, 'none', zeroblob(16), 1, 1)`, id, cose, other, cose)

	wrong := submitPanelPassword(h, email, "wrong")
	if wrong.Code != http.StatusUnauthorized || passkeyLoginCookie(wrong) != nil ||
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
		ticket := passkeyLoginCookie(rec)
		if rec.Code != http.StatusForbidden || ticket == nil || !ticket.HttpOnly || !ticket.Secure ||
			cookieNamed(rec, "hpg_session") != nil || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected only a protected challenge, status %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `id="passkey-restart" href="/auth/login"`) {
			t.Fatal("account challenge needs a link to restart password sign-in")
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
	const finishURL = "https://panel.example/auth/passkey/login/finish"
	handler := middleware.LoadSession(h.Sessions)(middleware.VerifyCSRF(
		middleware.RejectCrossSite(http.HandlerFunc(h.Passkeys.LoginFinish))))
	postFinish := func(body []byte, token string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, finishURL, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		if token != "" {
			req.Header.Set("X-CSRF-Token", token)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	finish := func(challenge string, credentialID []byte, flags byte, tickets ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		return postFinish(legacyKeyAssertion(t, key, challenge, credentialID, flags), "", tickets...)
	}
	const present, verified = 0x01, 0x04
	ticket, challenge := begin()
	if rec := finish(challenge, other, present|verified, ticket); rec.Code != http.StatusUnauthorized {
		t.Fatalf("another account's key: %d", rec.Code)
	}
	if rec := finish(challenge, id, present|verified, ticket); rec.Code != http.StatusBadRequest {
		t.Fatalf("reused rejected challenge: %d", rec.Code)
	}
	ticket, challenge = begin()
	if rec := finish(challenge, id, present, ticket); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no user verification: %d", rec.Code)
	}
	ticket, challenge = begin()
	packageExec(t, db, "UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = 7")
	if rec := finish(challenge, id, present|verified, ticket); rec.Code != http.StatusUnauthorized ||
		!strings.Contains(rec.Body.String(), "Account changed") || cookieNamed(rec, "hpg_session") != nil {
		t.Fatalf("stale password: %d %s", rec.Code, rec.Body.String())
	}
	ticket, challenge = begin()
	packageExec(t, db, "UPDATE users SET trust_generation = trust_generation + 1 WHERE id = 7")
	if rec := finish(challenge, id, present|verified, ticket); rec.Code != http.StatusUnauthorized ||
		!strings.Contains(rec.Body.String(), "Account changed") || cookieNamed(rec, "hpg_session") != nil {
		t.Fatalf("changed factors: %d %s", rec.Code, rec.Body.String())
	}
	ticket, challenge = begin()
	newer, nextChallenge := begin()
	if ticket.Name == newer.Name || ticket.Value == newer.Value {
		t.Fatal("overlapping logins must have independent ticket cookies")
	}
	if rec := finish(challenge, id, present|verified, newer); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing older cookie: %d", rec.Code)
	}
	swapped := &http.Cookie{Name: ticket.Name, Value: newer.Value}
	if rec := finish(challenge, id, present|verified, swapped); rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatched ticket: %d", rec.Code)
	}
	// Browsers send both cookies. The older tab must select its own ticket,
	// regardless of cookie order, and leave the newer one usable.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewRequest(http.MethodPost, finishURL, nil).URL
	jar.SetCookies(target, []*http.Cookie{newer, ticket})
	rec := finish(challenge, id, present|verified, jar.Cookies(target)...)
	session := cookieNamed(rec, "hpg_session")
	if rec.Code != http.StatusOK || session == nil {
		t.Fatalf("legacy key: %d %s", rec.Code, rec.Body.String())
	}
	res := rec.Result()
	defer res.Body.Close()
	jar.SetCookies(target, res.Cookies())
	cleared := false
	for _, c := range res.Cookies() {
		if c.Name == newer.Name {
			t.Fatal("older tab modified the newer cookie")
		}
		if c.Name == ticket.Name && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("finished ticket cookie was not cleared")
	}
	req := httptest.NewRequest(http.MethodGet, "https://panel.example/admin", nil)
	req.AddCookie(session)
	if s, err := h.Sessions.Load(t.Context(), req); err != nil || s == nil || s.UserID != 7 {
		t.Fatalf("wrong session after passkey login: %v", err)
	}
	if rec := finish(challenge, id, present|verified, newer, ticket); rec.Code != http.StatusBadRequest {
		t.Fatalf("reused challenge: %d", rec.Code)
	}
	// The newer tab now sends the first tab's session alongside its own
	// ticket. Only the CSRF rejection permits retrying the same assertion.
	body := legacyKeyAssertion(t, key, nextChallenge, id, present|verified)
	blocked := postFinish(body, "", jar.Cookies(target)...)
	token := blocked.Header().Get("X-CSRF-Token")
	if blocked.Code != http.StatusForbidden || token == "" || blocked.Header().Get("Set-Cookie") != "" {
		t.Fatalf("expected CSRF rejection before ticket consumption, got %d", blocked.Code)
	}
	if rec := postFinish(body, token, jar.Cookies(target)...); rec.Code != http.StatusOK || cookieNamed(rec, "hpg_session") == nil {
		t.Fatalf("newer tab failed: %d %s", rec.Code, rec.Body.String())
	}
	if countRows(t, db, `SELECT COUNT(*) FROM webauthn_credentials
		WHERE user_id = 7 AND last_used_at IS NOT NULL AND last_passwordless_at IS NULL`) != 1 {
		t.Fatal("password-assisted security key must record usage without proving passwordless login")
	}
}

func TestDiscoverableLoginRecordsOnlySuccessfulCredential(t *testing.T) {
	rdb := portalTestRedis(t)
	h, db := registerTestHandlers(t, "passkey-discoverable.db")
	h.Sessions = auth.NewSessionManager(rdb, "hpg_session", true, "lax", time.Minute)
	h.Sessions.SetEpochSource(db)
	wa, err := auth.NewWebAuthn("https://panel.example", "Panel")
	if err != nil {
		t.Fatal(err)
	}
	p := &PasskeyHandlers{DB: h.DB, RDB: rdb, Sessions: h.Sessions, Logger: h.Logger, WA: wa, Auth: h}
	key, cose := newLegacyKey(t)
	id := []byte("resident")
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (7, 'user@example.com', 'x', 'client')")
	packageExec(t, db, `INSERT INTO webauthn_credentials
		(id, user_id, credential_id, public_key, attestation_type, aaguid, user_present, user_verified)
		VALUES (10, 7, ?, ?, 'none', zeroblob(16), 1, 1), (11, 7, ?, ?, 'none', zeroblob(16), 1, 1)`,
		id, cose, []byte("unused"), cose)
	for _, flags := range []byte{0x01, 0x01 | 0x04} {
		begin := httptest.NewRecorder()
		p.LoginBegin(begin, httptest.NewRequest(http.MethodPost, "/auth/passkey/login/begin", nil))
		ticket := passkeyLoginCookie(begin)
		var opts struct {
			PublicKey struct {
				Challenge string
			}
		}
		if ticket == nil || json.Unmarshal(begin.Body.Bytes(), &opts) != nil || opts.PublicKey.Challenge == "" {
			t.Fatal("missing discoverable login challenge")
		}
		body := keyAssertion(t, key, opts.PublicKey.Challenge, id, flags, (&auth.WAUser{ID: 7}).WebAuthnID())
		req := httptest.NewRequest(http.MethodPost, "https://panel.example/auth/passkey/login/finish", bytes.NewReader(body))
		req.AddCookie(ticket)
		rec := httptest.NewRecorder()
		p.LoginFinish(rec, req)
		proven := countRows(t, db, "SELECT COUNT(*) FROM webauthn_credentials WHERE last_passwordless_at IS NOT NULL")
		if flags == 0x01 {
			if rec.Code != http.StatusUnauthorized || proven != 0 {
				t.Fatalf("touch alone returned %d and marked %d credentials", rec.Code, proven)
			}
			continue
		}
		if rec.Code != http.StatusOK || cookieNamed(rec, "hpg_session") == nil || proven != 1 ||
			countRows(t, db, "SELECT COUNT(*) FROM webauthn_credentials WHERE id = 10 AND last_passwordless_at IS NOT NULL") != 1 {
			t.Fatalf("discoverable login returned %d and marked %d credentials", rec.Code, proven)
		}
	}
}

// Model a non-discoverable ES256 security key.
func newLegacyKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	// COSE EC2 key (kty 2, alg -7, crv 1). The uncompressed point is
	// 0x04 followed by fixed-width X and Y coordinates, including leading zeros.
	cose := []byte{0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32}
	cose = append(cose, point[1:33]...)
	cose = append(cose, 0x22, 0x58, 32)
	return key, append(cose, point[33:]...)
}

// Model an authenticator without a counter or a resident user handle.
func legacyKeyAssertion(t *testing.T, key *ecdsa.PrivateKey, challenge string, id []byte, flags byte) []byte {
	t.Helper()
	return keyAssertion(t, key, challenge, id, flags, nil)
}

func keyAssertion(t *testing.T, key *ecdsa.PrivateKey, challenge string, id []byte, flags byte, userHandle []byte) []byte {
	t.Helper()
	// Preserve the browser's clientDataJSON field order in the signed bytes.
	client, err := json.Marshal(struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{"webauthn.get", challenge, "https://panel.example", false})
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte("panel.example"))
	data := append(rp[:], flags, 0, 0, 0, 0)
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(data, clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	response := map[string]string{
		"authenticatorData": encode(data),
		"clientDataJSON":    encode(client),
		"signature":         encode(sig),
	}
	if userHandle != nil {
		response["userHandle"] = encode(userHandle)
	}
	body, err := json.Marshal(map[string]any{
		"id": encode(id), "rawId": encode(id), "type": "public-key",
		"response":               response,
		"clientExtensionResults": map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}
