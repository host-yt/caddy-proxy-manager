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
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/oauth2x"
	"github.com/host-yt/caddy-proxy-manager/internal/oidc"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestPasskeyDeletePreservesLoginMethod(t *testing.T) {
	a, db := registerTestHandlers(t, "passkey-delete.db")
	db.SetMaxOpenConns(1)
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, password_set, role, has_passkey)
		VALUES (1, 'user@example.test', 'x', 0, 'client', 1)`)
	packageExec(t, db, `INSERT INTO webauthn_credentials (id, user_id, credential_id, public_key, user_verified, last_used_at, last_passwordless_at)
		VALUES (10, 1, X'10', X'01', 1, CURRENT_TIMESTAMP, NULL),
		       (11, 1, X'11', X'02', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`)
	a.OIDC = &oidc.Service{DB: db}
	a.OAuth2X = &oauth2x.Service{DB: a.DB}
	h := &PasskeyHandlers{DB: a.DB, Logger: a.Logger, Auth: a}
	router := chi.NewRouter()
	router.Delete("/passkeys/{id}", h.Delete)
	remove := func(id string, status, remaining int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodDelete, "/passkeys/"+id, nil)
		r = r.WithContext(middleware.ContextWithSession(r.Context(), &auth.Session{UserID: 1, Role: "client"}))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != status || countRows(t, db, "SELECT COUNT(*) FROM webauthn_credentials") != remaining ||
			countRows(t, db, "SELECT COUNT(*) FROM users WHERE has_passkey = EXISTS (SELECT 1 FROM webauthn_credentials)") != 1 {
			t.Fatalf("delete %s returned %d, expected %d and %d remaining with matching flag", id, w.Code, status, remaining)
		}
	}
	remove("12", http.StatusNotFound, 2)
	remove("11", http.StatusConflict, 2)  // 10 may be a non-discoverable legacy credential
	remove("10", http.StatusNoContent, 1) // the proven credential stays
	packageExec(t, db, `INSERT INTO webauthn_credentials (id, user_id, credential_id, public_key, user_verified, last_passwordless_at)
		VALUES (12, 1, X'12', X'03', 1, CURRENT_TIMESTAMP)`)
	remove("12", http.StatusNoContent, 1) // two proven credentials
	remove("11", http.StatusConflict, 1)
	packageExec(t, db, "UPDATE users SET password_set = 1")
	packageExec(t, db, store.UpsertSettingSQL(), "oidc.password_login_disabled", "1", 0)
	remove("11", http.StatusConflict, 1)
	packageExec(t, db, `INSERT INTO oauth_identities (user_id, provider, issuer, subject)
		VALUES (1, 'oidc', 'https://issuer.example', 'user')`)
	remove("11", http.StatusConflict, 1)
	set := func(key, value string) {
		t.Helper()
		packageExec(t, db, store.UpsertSettingSQL(), key, value, 0)
	}
	set("oidc.issuer", "https://issuer.example")
	set("oidc.enabled", "1")
	set("oidc.client_id", "panel")
	remove("11", http.StatusConflict, 1) // no redirect setting
	for _, redirect := range []string{
		"", " ", "/auth/oidc/callback", "https:///callback", "ftp://panel.example/callback",
		"https://panel.example:65536/callback", "https://panel.example/callback#fragment",
	} {
		set("oidc.redirect_url", redirect)
		remove("11", http.StatusConflict, 1)
	}
	set("oidc.redirect_url", "https://panel.example/auth/oidc/callback")
	set("oidc.client_id", "")
	remove("11", http.StatusConflict, 1) // missing client ID
	set("oidc.enabled", "0")
	set("oidc.client_id", "panel")
	remove("11", http.StatusConflict, 1) // disabled
	set("oidc.enabled", "1")
	set("oidc.issuer", "https://issuer.example/")
	remove("11", http.StatusConflict, 1) // distinct issuer
	set("oidc.issuer", "https://issuer.example")
	packageExec(t, db, store.UpsertSettingSQL(), "oidc.client_secret", "invalid", 1)
	remove("11", http.StatusConflict, 1)
	set("oidc.client_secret", "")
	packageExec(t, db, `CREATE TRIGGER fail_flag BEFORE UPDATE OF has_passkey ON users
		BEGIN SELECT RAISE(ABORT, 'flag unavailable'); END`)
	remove("11", http.StatusInternalServerError, 1)
	packageExec(t, db, "DROP TRIGGER fail_flag")
	set("oidc.enabled", "0")
	packageExec(t, db, `INSERT INTO oauth_identities (user_id, provider, issuer, subject)
		VALUES (1, 'github', 'github', '123')`)
	packageExec(t, db, `INSERT INTO oauth_providers (provider, enabled, client_id, client_secret, is_encrypted)
		VALUES ('github', 1, 'panel', 'bad ciphertext', 1)`)
	remove("11", http.StatusConflict, 1) // no crypto manager
	a.OAuth2X.State = newLoginCSRFHandlers(t, "s").State
	remove("11", http.StatusConflict, 1) // corrupt ciphertext
	for _, secret := range []string{" ", "valid"} {
		ct, err := a.OAuth2X.State.Encrypt(secret)
		if err != nil {
			t.Fatal(err)
		}
		packageExec(t, db, "UPDATE oauth_providers SET client_secret = ?", ct)
		if secret == " " {
			remove("11", http.StatusConflict, 1)
		}
	}
	remove("11", http.StatusNoContent, 0)
}

func TestOAuthUnlinkCountsOnlyConfiguredSocialLogins(t *testing.T) {
	a, db := registerTestHandlers(t, "oauth-unlink.db")
	db.SetMaxOpenConns(1)
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, password_set, role)
		VALUES (1, 'user@example.test', 'x', 0, 'client')`)
	packageExec(t, db, `INSERT INTO oauth_identities (id, user_id, provider, issuer, subject)
		VALUES (10, 1, 'github', 'github', '123'), (11, 1, 'google', 'google', '456')`)
	packageExec(t, db, `INSERT INTO oauth_providers (provider, enabled, client_id, client_secret, is_encrypted)
		VALUES ('google', 0, 'panel', 'test', 0)`)
	a.OAuth2X = &oauth2x.Service{DB: a.DB, State: newLoginCSRFHandlers(t, "s").State}
	h := &OAuthIdentityHandlers{DB: a.DB, Logger: a.Logger, Auth: a}
	router := chi.NewRouter()
	router.Delete("/identities/{id}", h.Unlink)
	unlink := func(id string, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodDelete, "/identities/"+id, nil)
		r = r.WithContext(middleware.ContextWithSession(r.Context(), &auth.Session{UserID: 1, Role: "client"}))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("unlink %s: got %d, want %d", id, w.Code, want)
		}
	}
	unlink("10", http.StatusConflict) // disabled
	packageExec(t, db, "UPDATE oauth_providers SET enabled = 1, client_secret = NULL")
	unlink("10", http.StatusConflict) // missing secret
	packageExec(t, db, "UPDATE oauth_providers SET client_secret = 'test'")
	packageExec(t, db, "UPDATE oauth_identities SET issuer = 'Google' WHERE id = 11")
	unlink("10", http.StatusConflict) // mismatched issuer
	packageExec(t, db, "UPDATE oauth_identities SET issuer = 'google' WHERE id = 11")
	packageExec(t, db, "UPDATE oauth_providers SET is_encrypted = 1")
	unlink("10", http.StatusConflict) // invalid encrypted secret
	packageExec(t, db, "UPDATE oauth_providers SET is_encrypted = 0")
	unlink("11", http.StatusConflict) // unconfigured GitHub cannot replace Google
	unlink("10", http.StatusNoContent)
	if countRows(t, db, "SELECT COUNT(*) FROM oauth_identities WHERE id = 10") != 0 ||
		countRows(t, db, "SELECT COUNT(*) FROM oauth_identities WHERE id = 11") != 1 {
		t.Fatal("expected only the working Google identity to remain")
	}
	packageExec(t, db, `INSERT INTO webauthn_credentials (user_id, credential_id, public_key, user_verified, last_used_at)
		VALUES (1, X'10', X'01', 1, NULL), (1, X'11', X'02', 0, CURRENT_TIMESTAMP)`)
	unlink("11", http.StatusConflict) // neither credential proves a verified discoverable login
	if err := auth.BumpSignCount(t.Context(), db, []byte{0x11}, 0); err != nil {
		t.Fatal(err)
	}
	unlink("11", http.StatusConflict) // bumping the counter is not proof of passwordless use
	packageExec(t, db, "UPDATE webauthn_credentials SET last_passwordless_at = NOW() WHERE credential_id = X'11'")
	unlink("11", http.StatusNoContent)
}

func TestFinalizeLoginAtVerifiesOnlyCompletedOIDCLogin(t *testing.T) {
	rdb := portalTestRedis(t)
	h, db := registerTestHandlers(t, "oidc-login.db")
	h.Sessions = auth.NewSessionManager(rdb, "hpg_session", true, "lax", time.Minute)
	h.Sessions.SetEpochSource(db)
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, role, auth_epoch)
		VALUES (7, 'owner@example.com', 'unused', 'admin', 2)`)
	const loginID = "saved-settings"
	ctx := context.WithValue(t.Context(), oidcLoginKey{}, loginID)
	req := httptest.NewRequest(http.MethodGet, "https://panel.example/auth/oidc/callback", nil)
	stale := httptest.NewRecorder()
	h.finalizeLoginAt(ctx, stale, req, 7, 1, 0, "oidc", "sso")
	if stale.Code != http.StatusSeeOther || cookieNamed(stale, "hpg_session") != nil ||
		countRows(t, db, "SELECT COUNT(*) FROM settings WHERE `key` = 'oidc.verified_login'") != 0 {
		t.Fatal("stale OIDC login must not create a session or verify settings")
	}

	rec := httptest.NewRecorder()
	h.finalizeLoginAt(ctx, rec, req, 7, 2, 0, "oidc", "sso")
	if rec.Code != http.StatusSeeOther || cookieNamed(rec, "hpg_session") == nil {
		t.Fatalf("expected a session after OIDC login, status %d", rec.Code)
	}
	var verified string
	if err := db.QueryRow("SELECT value FROM settings WHERE `key` = ?", oidcVerifiedLogin).Scan(&verified); err != nil || verified != loginID {
		t.Fatalf("verified login = %q, want %q, err = %v", verified, loginID, err)
	}
}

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
