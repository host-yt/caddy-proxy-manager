package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

func passkeyLoginCookie(rec *httptest.ResponseRecorder) *http.Cookie {
	res := rec.Result()
	defer res.Body.Close()
	for _, c := range res.Cookies() {
		if strings.HasPrefix(c.Name, "hpg_wa_login") && c.Value != "" {
			return c
		}
	}
	return nil
}

// LoginFinish is anonymous (no CSRF-middleware body cap), so it must bound
// the body itself.
func TestPasskeyLoginFinishBodyLimit(t *testing.T) {
	wa, err := auth.NewWebAuthn("https://panel.example", "Panel")
	if err != nil {
		t.Fatal(err)
	}
	h := &PasskeyHandlers{
		WA: wa, RDB: portalTestRedis(t), Sessions: &auth.Manager{},
		DB: func() *sql.DB { return &sql.DB{} }, // requests stop before credential lookup
	}
	for _, tc := range []struct {
		size    int
		chunked bool
		want    int
	}{
		{maxPasskeyAssertionBytes, false, http.StatusBadRequest},
		{maxPasskeyAssertionBytes + 1, false, http.StatusRequestEntityTooLarge},
		{maxPasskeyAssertionBytes + 1, true, http.StatusRequestEntityTooLarge},
	} {
		begin := httptest.NewRecorder()
		h.LoginBegin(begin, httptest.NewRequest(http.MethodPost, "/auth/passkey/login/begin", nil))
		ticket := passkeyLoginCookie(begin)
		if ticket == nil {
			t.Fatalf("begin: %d, no ticket", begin.Code)
		}
		req := httptest.NewRequest(http.MethodPost, "/auth/passkey/login/finish",
			strings.NewReader("{}"+strings.Repeat(" ", tc.size-2)))
		req.AddCookie(ticket)
		if tc.chunked {
			req.ContentLength = -1
		}
		rec := httptest.NewRecorder()
		h.LoginFinish(rec, req)
		if rec.Code != tc.want {
			t.Errorf("size %d chunked %v: got %d, want %d", tc.size, tc.chunked, rec.Code, tc.want)
		}
	}
}

func TestPasskeyConsumeSingleUse(t *testing.T) {
	rdb := portalTestRedis(t)
	h := &PasskeyHandlers{RDB: rdb}
	ctx := context.Background()
	ticket, err := h.stash(ctx, "wa:test:", &webauthn.SessionData{Challenge: "c"})
	if err != nil {
		t.Fatal(err)
	}
	var sd webauthn.SessionData
	if err := h.consume(ctx, "wa:test:"+ticket, &sd); err != nil || sd.Challenge != "c" {
		t.Fatalf("first consume: %v %q", err, sd.Challenge)
	}
	if err := h.consume(ctx, "wa:test:"+ticket, &sd); err == nil {
		t.Fatal("second consume must fail")
	}
}

func TestPasskeyReloadPreservesBackupFlags(t *testing.T) {
	_, db := registerTestHandlers(t, "passkey-backup.db")
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (7, 'owner@example.com', 'unused', 'admin')")
	packageExec(t, db, `INSERT INTO webauthn_credentials
		(user_id, credential_id, public_key, user_present, user_verified, backup_eligible, backup_state)
		VALUES (7, 'key', 'public', 1, 1, 1, 0)`)
	for _, backedUp := range []bool{false, true} {
		packageExec(t, db, "UPDATE webauthn_credentials SET backup_state = ?", backedUp)
		creds, err := auth.LoadCredentialsForUser(t.Context(), db, 7)
		if err != nil {
			t.Fatal(err)
		}
		want := protocol.FlagUserPresent | protocol.FlagUserVerified | protocol.FlagBackupEligible
		if backedUp {
			want |= protocol.FlagBackupState
		}
		if len(creds) != 1 || creds[0].Flags != webauthn.NewCredentialFlags(want) {
			t.Fatalf("lost backup flags on reload, backed up = %t", backedUp)
		}
	}
}

func TestPasskeyLoginPreservesPasswordProof(t *testing.T) {
	wa, err := auth.NewWebAuthn("https://panel.example", "Panel")
	if err != nil {
		t.Fatal(err)
	}
	key, cose := newLegacyKey(t)
	id := []byte("legacy-key")
	// Load the enrollment through the same path as a password challenge.
	// A touch-only enrollment must not acquire verification on reload.
	_, db := registerTestHandlers(t, "passkey-proof.db")
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (7, 'owner@example.com', 'unused', 'admin')")
	packageExec(t, db, `INSERT INTO webauthn_credentials
		(user_id, credential_id, public_key, attestation_type, aaguid, user_present, user_verified)
		VALUES (7, ?, ?, 'none', zeroblob(16), 1, 0)`, id, cose)
	user, err := auth.LoadWAUser(t.Context(), db, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(user.Creds) != 1 || !user.Creds[0].Flags.UserPresent || user.Creds[0].Flags.UserVerified {
		t.Fatal("touch-only enrollment must preserve presence without verification")
	}
	if user.Creds[0].Flags != webauthn.NewCredentialFlags(protocol.FlagUserPresent) {
		t.Fatal("touch-only enrollment lost its authenticator flags")
	}
	packageExec(t, db, "UPDATE webauthn_credentials SET user_verified = 1 WHERE credential_id = ?", id)
	user, err = auth.LoadWAUser(t.Context(), db, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(user.Creds) != 1 || !user.Creds[0].Flags.UserVerified {
		t.Fatal("lost verification at enrollment")
	}
	if user.Creds[0].Flags != webauthn.NewCredentialFlags(protocol.FlagUserPresent|protocol.FlagUserVerified) {
		t.Fatal("verified enrollment lost its authenticator flags")
	}
	_, sd, err := wa.Lib().BeginLogin(user)
	if err != nil {
		t.Fatal(err)
	}
	want := passkeyLogin{
		SessionData: *sd,
		AccountID:   user.ID,
		Epoch:       2,
		Generation:  3,
	}
	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var got passkeyLogin
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.SessionData.Challenge != sd.Challenge || !bytes.Equal(got.SessionData.UserID, user.WebAuthnID()) ||
		got.AccountID != want.AccountID || got.Epoch != want.Epoch || got.Generation != want.Generation {
		t.Fatal("login ticket lost its challenge or password proof")
	}
	// Verify the signed assertion directly so a fixture error is visible
	// even without Redis and cannot be mistaken for a stale password.
	touchOnly := legacyKeyAssertion(t, key, sd.Challenge, id, 0x01)
	unverified, err := protocol.ParseCredentialRequestResponseBytes(touchOnly)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wa.Lib().ValidateLogin(user, got.SessionData, unverified); err == nil {
		t.Fatal("verification at enrollment must not satisfy verification at login")
	}
	body := legacyKeyAssertion(t, key, sd.Challenge, id, 0x01|0x04)
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Response.UserHandle) != 0 {
		t.Fatal("non-discoverable key supplied a user handle")
	}
	cred, err := wa.Lib().ValidateLogin(user, got.SessionData, parsed)
	if err != nil {
		t.Fatalf("validate non-discoverable key after ticket round trip: %v (%#v)", err, err)
	}
	if !cred.Flags.UserVerified || !bytes.Equal(cred.ID, id) {
		t.Fatal("expected a verified assertion for the requested credential")
	}
}

func TestLegacyLoginTicketMatchesChallenge(t *testing.T) {
	h := &PasskeyHandlers{RDB: portalTestRedis(t)}
	ctx := t.Context()
	sd := webauthn.SessionData{Challenge: "previous"}
	ticket, err := h.stash(ctx, "wa:login:", &sd)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/auth/passkey/login/finish", nil)
	req.AddCookie(&http.Cookie{Name: "hpg_wa_login", Value: ticket})
	if h.legacyLoginTicket(ctx, req, "other") != nil {
		t.Fatal("unrelated assertion selected the pre-upgrade ticket")
	}
	c := h.legacyLoginTicket(ctx, req, sd.Challenge)
	if c == nil || c.Value != ticket {
		t.Fatal("matching pre-upgrade ticket unavailable")
	}
	login, err := h.consumeLogin(ctx, "wa:login:", c)
	if err != nil || login.SessionData.Challenge != sd.Challenge || login.AccountID != 0 {
		t.Fatalf("consume pre-upgrade ticket: %v %q, account %d", err, login.SessionData.Challenge, login.AccountID)
	}
}
