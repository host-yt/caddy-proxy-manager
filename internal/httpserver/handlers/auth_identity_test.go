package handlers

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/config"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestSettingsOAuthCallbacksAndInvitationsUseRuntimeURL(t *testing.T) {
	db := mtlsTLSEditDB(t)
	state, err := installstate.New(t.TempDir(), rand.Text()+rand.Text())
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Save(&installstate.State{App: &installstate.AppState{URL: "http://panel.example"}}); err != nil {
		t.Fatal(err)
	}
	packageExec(t, db, store.UpsertSettingSQL(), "oidc.redirect_url", "https://id.example/custom", 0)
	h := editFormHandlers(t, db)
	h.State, h.AppURL = state, "https://panel.example/"
	req := httptest.NewRequest(http.MethodGet, "/admin/settings", nil)
	req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 1, Role: "super_admin"}))
	rec := httptest.NewRecorder()
	if got := h.invitationURL(req, "sample"); got != "https://panel.example/auth/reset?token=sample" {
		t.Errorf("invitation after HTTPS upgrade: %q", got)
	}
	h.SettingsPage(rec, req)
	html := rec.Body.String()
	for _, provider := range []string{"github", "google"} {
		path := "/auth/" + provider + "/callback"
		if !strings.Contains(html, `value="https://panel.example`+path+`"`) || strings.Contains(html, "http://panel.example"+path) {
			t.Errorf("incorrect %s callback after HTTPS upgrade (status %d)", provider, rec.Code)
		}
	}
	if !strings.Contains(html, `value="https://id.example/custom"`) {
		t.Error("saved OIDC redirect was lost")
	}
}

func TestProviderEmailMatch(t *testing.T) {
	h, db := registerTestHandlers(t, "provider-match.db")
	ctx := context.Background()
	const email = "owner@example.com"
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (7, ?, 'original', 'admin')", email)
	ident := providerIdentity{"github", "subject", email, "github"}
	save := func(byEmail bool) error {
		_, err := h.saveProviderIdentity(ctx, 7, 0, ident, byEmail, nil)
		return err
	}
	if err := save(true); !errors.Is(err, errLocalEmailUnverified) {
		t.Fatalf("unverified local address: %v", err)
	}
	packageExec(t, db, "UPDATE users SET email_verified = 1")
	for _, provider := range []string{"github", "google", "oidc"} {
		ident.provider, ident.issuer = provider, provider
		for _, flags := range [][3]int{{1, 0, 0}, {0, 1, 0}, {0, 0, 1}} {
			packageExec(t, db, "UPDATE users SET totp_enabled = ?, sms_otp_enabled = ?, email_otp_enabled = ?", flags[0], flags[1], flags[2])
			if err := save(true); !errors.Is(err, errProviderOTPRequired) {
				t.Fatalf("%s flags %v: %v", provider, flags, err)
			}
		}
	}
	if countRows(t, db, "SELECT COUNT(*) FROM oauth_identities") != 0 {
		t.Fatal("email challenge created a link")
	}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback", nil)
	if _, ok := h.prepareProviderLogin(ctx, rec, r, 7, 0, "admin", email, ident, true); ok ||
		rec.Code != http.StatusServiceUnavailable || len(rec.Header().Values("Set-Cookie")) != 0 ||
		countRows(t, db, "SELECT COUNT(*) FROM oauth_identities") != 0 {
		t.Fatal("missing challenge store must stop sign-in without linking")
	}
	ident.provider, ident.issuer = "github", "github"
	packageExec(t, db, "UPDATE users SET email_otp_enabled = 0")
	if err := save(true); err != nil {
		t.Fatalf("verified email: %v", err)
	}
	packageExec(t, db, "UPDATE users SET email_verified = 0, totp_enabled = 1")
	if err := save(false); err != nil {
		t.Fatalf("returning linked identity: %v", err)
	}
	packageExec(t, db, "UPDATE users SET email_verified = 1, totp_enabled = 0")
	ident.subject = "different"
	if err := save(true); err == nil {
		t.Fatal("matched a second subject from the same provider")
	}
	ident.provider, ident.issuer = "google", "google"
	packageExec(t, db, "ALTER TABLE users RENAME COLUMN totp_enabled TO unavailable")
	if err := save(true); err == nil || countRows(t, db, "SELECT COUNT(*) FROM oauth_identities") != 1 {
		t.Fatal("factor lookup failure permitted a new link")
	}
}

func TestVerifiedLegacyOIDCLink(t *testing.T) {
	h, db := registerTestHandlers(t, "legacy-link.db")
	ident := providerIdentity{"oidc", "subject", "owner@example.com", "https://issuer.example"}
	packageExec(t, db, "REPLACE INTO settings (`key`, value) VALUES ('oidc.password_login_disabled','1'), ('oidc.enabled','1'), ('oidc.issuer',?)", ident.issuer)
	packageExec(t, db, `INSERT INTO users (id,email,password_hash,role,email_verified,sso_adopted)
		VALUES (7,?,'original','client',1,NULL)`, ident.email)
	if _, err := h.saveProviderIdentity(t.Context(), 7, 0, ident, true, nil); !errors.Is(err, errProviderLinkRequired) {
		t.Fatalf("email match: %v", err)
	}
	script, err := os.ReadFile("../../../scripts/link-legacy-oidc.sql")
	if err != nil {
		t.Fatal(err)
	}
	var created string
	if err := db.QueryRow("SELECT CAST(created_at AS CHAR) FROM users WHERE id=7").Scan(&created); err != nil {
		t.Fatal(err)
	}
	link := func(issuer, subject string, epoch, want int64) {
		t.Helper()
		res, err := db.Exec(string(script), issuer, subject, 7, ident.email, created, epoch)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := res.RowsAffected(); err != nil || n != want {
			t.Fatalf("linked %d rows, want %d: %v", n, want, err)
		}
	}
	link("https://other.example", ident.subject, 0, 0)
	link(ident.issuer, ident.subject, 1, 0)
	link(ident.issuer, ident.subject, 0, 1)
	link(ident.issuer, "another", 0, 0)
	if _, err := h.saveProviderIdentity(t.Context(), 7, 0, ident, false, nil); err != nil {
		t.Fatal(err)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE sso_adopted=1 AND password_hash='original' AND auth_epoch=0") != 1 {
		t.Fatal("expected a linked sign-in with existing credentials preserved")
	}
}

func TestRecoveryKeepsSSOAdoption(t *testing.T) {
	h, db := registerTestHandlers(t, "sso-recovery.db")
	ctx := t.Context()
	const email = "owner@example.com"
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role, email_verified) VALUES (7, ?, 'original', 'client', 1)", email)
	ident := providerIdentity{"oidc", "subject", email, "issuer"}
	if epoch, err := h.saveProviderIdentity(ctx, 7, 0, ident, true, nil); err != nil || epoch != 1 {
		t.Fatalf("first adoption: epoch %d, %v", epoch, err)
	}
	checkRecoveryRelink(t, h, ident, nil)
}

func TestRecoveryBeforeSSOAdoptionMigration(t *testing.T) {
	t.Run("retained history", func(t *testing.T) { checkRecoveryUpgrade(t, false) })
	t.Run("pruned history", func(t *testing.T) { checkRecoveryUpgrade(t, true) })
}

func checkRecoveryUpgrade(t *testing.T, pruned bool) {
	t.Helper()
	prev := store.Driver()
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := store.Open(t.Context(), "sqlite3", filepath.Join(t.TempDir(), "upgrade.db"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := store.MigrateUpTo(t.Context(), db, proxygateway.MigrationsFS, "migrations", 191); err != nil {
		t.Fatal(err)
	}
	h := &AuthHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default()}
	ident := providerIdentity{"oidc", "subject", "owner@example.com", "issuer"}
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role, email_verified) VALUES (7, ?, '', 'client', 1)", ident.email)
	packageExec(t, db, "INSERT INTO oauth_identities (user_id, provider, subject, issuer) VALUES (7, 'oidc', 'subject', 'issuer')")
	packageExec(t, db, "INSERT INTO audit_log (user_id, actor_type, action, entity) VALUES (7, 'user', 'oidc.login.success', 'auth')")
	checkRecoveryRelink(t, h, ident, func(epoch int64) {
		if pruned {
			packageExec(t, db, "DELETE FROM audit_log WHERE user_id = 7")
		}
		if err := store.MigrateUpTo(t.Context(), db, proxygateway.MigrationsFS, "migrations", 192); err != nil {
			t.Fatal(err)
		}
		if !pruned {
			return
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback", nil)
		if _, ok := h.prepareProviderLogin(t.Context(), rec, req, 7, epoch, "client", ident.email, ident, true); ok ||
			rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "link+this+provider+in+Account") ||
			!strings.Contains(rec.Header().Get("Location"), "contact+your+administrator") ||
			countRows(t, db, "SELECT COUNT(*) FROM users WHERE id = 7 AND sso_adopted IS NULL") != 1 ||
			countRows(t, db, "SELECT COUNT(*) FROM oauth_identities") != 0 {
			t.Fatal("email match with pruned history must require an explicit account link")
		}
		binding, err := auth.SessionBinding(t.Context(), db, 7, epoch, ident.email)
		if err != nil {
			t.Fatal(err)
		}
		sess := &auth.Session{UserID: 7, Epoch: epoch, Email: ident.email, Binding: binding}
		if next, err := h.saveProviderIdentity(t.Context(), 7, epoch, ident, false, sess); err != nil || next != epoch {
			t.Fatalf("confirmed link: epoch %d, %v", next, err)
		}
	})
}

func checkRecoveryRelink(t *testing.T, h *AuthHandlers, ident providerIdentity, upgrade func(int64)) {
	t.Helper()
	ctx, db := t.Context(), h.DB()
	token, err := auth.CreateResetTokenIfDue(ctx, db, 7, ident.email, "")
	if err != nil || token == "" {
		t.Fatalf("reset link: %v", err)
	}
	_, epoch, _, err := h.resetPassword(ctx, db, token, "replacement-password")
	if err != nil || countRows(t, db, "SELECT COUNT(*) FROM oauth_identities") != 0 {
		t.Fatalf("reset must remove links: %v", err)
	}
	var replacement string
	if err := db.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE id = 7").Scan(&replacement); err != nil || replacement == "" {
		t.Fatalf("missing replacement password: %v", err)
	}
	packageExec(t, db, "INSERT INTO webauthn_credentials (user_id, credential_id, public_key) VALUES (7, 'key', 'public')")
	packageExec(t, db, "INSERT INTO api_keys (user_id, name, key_prefix, key_hash, auth_epoch) VALUES (7, 'new', '12345678', 'hash', ?)", epoch)
	if upgrade != nil {
		upgrade(epoch)
	}
	if next, err := h.saveProviderIdentity(ctx, 7, epoch, ident, true, nil); err != nil || next != epoch {
		t.Fatalf("relink after recovery: epoch %d, %v", next, err)
	}
	var current string
	if err := db.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE id = 7 AND password_set = 1 AND sso_adopted = 1").Scan(&current); err != nil || current != replacement {
		t.Fatalf("relink changed the replacement password: %v", err)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM webauthn_credentials") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM api_keys WHERE revoked_at IS NULL") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM oauth_identities") != 1 {
		t.Fatal("relink retired credentials from after recovery")
	}
}

func TestProviderLoginChallenge(t *testing.T) {
	rdb := portalTestRedis(t)
	h, db := registerTestHandlers(t, "provider-challenge.db")
	h.RDB = rdb
	t.Setenv("APP_ENV", "production")
	policy := config.LoadUnvalidated().Security
	h.Sessions = auth.NewSessionManager(rdb, "hpg_session", policy.SessionCookieSecure, "lax", time.Minute)
	h.Sessions.SetStrictSecure(policy.SessionCookieSecureStrict)
	h.Sessions.SetEpochSource(db)
	const email = "owner@example.com"
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, role, email_verified, totp_enabled)
		VALUES (7, ?, 'original', 'client', 1, 1)`, email)
	for _, provider := range []string{"github", "google", "oidc"} {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://panel.example/auth/"+provider+"/callback", nil)
		if provider == "oidc" {
			r.TLS = nil
		}
		ident := providerIdentity{provider, "subject", email, provider}
		_, ok := h.prepareProviderLogin(r.Context(), rec, r, 7, 0, "client", email, ident, true)
		pending := cookieNamed(rec, "hpg_2fa_pending")
		if ok || rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/auth/2fa" ||
			pending == nil || cookieNamed(rec, "hpg_session") != nil {
			t.Fatalf("%s: expected only a challenge, status %d", provider, rec.Code)
		}
		if !pending.HttpOnly || !pending.Secure || pending.SameSite != http.SameSiteLaxMode {
			t.Fatalf("%s: pending cookie missing HTTPS protections", provider)
		}
		r.AddCookie(pending)
		if p, ok := h.readPending2FA(r); !ok || p.UserID != 7 || p.Via != provider || !h.consumePending2FA(r) {
			t.Fatalf("%s: wrong pending challenge", provider)
		}
	}
	if countRows(t, db, "SELECT COUNT(*) FROM oauth_identities") != 0 ||
		countRows(t, db, "SELECT COUNT(*) FROM users WHERE password_hash = 'original' AND auth_epoch = 0") != 1 {
		t.Fatal("challenge changed login methods")
	}
}

func TestAdminProviderRequiresPasskeyBeforeLinking(t *testing.T) {
	h, db := registerTestHandlers(t, "provider-passkey.db")
	db.SetMaxOpenConns(1)
	const email = "staff@example.com"
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role, email_verified) VALUES (7, ?, 'original', 'admin', 1)", email)
	packageExec(t, db, "INSERT INTO webauthn_credentials (user_id, credential_id, public_key) VALUES (7, 'key', 'public')")
	h.Admin2FARequired = func() (bool, error) { return true, nil }
	for _, provider := range []string{"github", "google", "oidc"} {
		ident := providerIdentity{provider, "subject", email, provider}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/"+provider+"/callback", nil)
		if _, ok := h.prepareProviderLogin(t.Context(), rec, req, 7, 0, "admin", email, ident, true); ok ||
			rec.Code != http.StatusForbidden || passkeyLoginCookie(rec) != nil ||
			countRows(t, db, "SELECT COUNT(*) FROM oauth_identities") != 0 {
			t.Fatalf("%s: expected a passkey prompt without linking", provider)
		}
	}
	ident := providerIdentity{"github", "subject", email, "github"}
	packageExec(t, db, "UPDATE users SET totp_enabled = 1")
	if _, err := h.saveProviderIdentity(t.Context(), 7, 0, ident, true, nil); !errors.Is(err, errProviderOTPRequired) {
		t.Fatalf("enrolled code must remain available: %v", err)
	}
	packageExec(t, db, "UPDATE users SET totp_enabled = 0")
	if err := SaveIdentity(t.Context(), db, 7, ident.provider, ident.subject, email, ident.issuer); err != nil {
		t.Fatal(err)
	}
	if _, err := h.saveProviderIdentity(t.Context(), 7, 0, ident, false, nil); err != nil {
		t.Fatalf("returning linked identity: %v", err)
	}
}

func TestSSOJumpChallengeOnMigratedSchema(t *testing.T) {
	rdb := portalTestRedis(t)
	h, db := registerTestHandlers(t, "sso-jump.db")
	h.RDB = rdb
	h.Sessions = auth.NewSessionManager(rdb, "hpg_session", true, "lax", time.Minute)
	h.Sessions.SetEpochSource(db)
	state, err := installstate.New(t.TempDir(), rand.Text()+rand.Text())
	if err != nil {
		t.Fatal(err)
	}
	h.State = state
	secret := rand.Text()
	enc, err := state.Encrypt(secret)
	if err != nil {
		t.Fatal(err)
	}
	packageExec(t, db, store.UpsertSettingSQL(), "sso_jump.enabled", "1", 0)
	packageExec(t, db, store.UpsertSettingSQL(), "sso_jump.secret_e2", enc, 1)
	jump := func(email string) (*http.Request, *httptest.ResponseRecorder) {
		query := fmt.Sprintf("email=%s&exp=%d", url.QueryEscape(email), time.Now().Add(time.Minute).Unix())
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(query))
		target := fmt.Sprintf("https://panel.example/auth/sso/jump?%s&sig=%x", query, mac.Sum(nil))
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		h.SSOJump(rec, req)
		return req, rec
	}

	t.Run("clients only by default", func(t *testing.T) {
		packageExec(t, db, "DELETE FROM settings WHERE `key` = 'sso_jump.allow_admin_login'")
		for i, role := range []string{"super_admin", "admin", "reseller", "support", "api", "client"} {
			uid, email := 10+i, role+"-jump@example.com"
			packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (?, ?, 'original', ?)", uid, email, role)
			if role == "client" {
				packageExec(t, db, "INSERT INTO clients (user_id, display_name) VALUES (?, 'Client')", uid)
			}
			_, rec := jump(email)
			session := cookieNamed(rec, "hpg_session")
			if role == "client" {
				if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/app" || session == nil {
					t.Fatalf("client jump failed, status %d", rec.Code)
				}
				continue
			}
			if rec.Code != http.StatusForbidden || session != nil ||
				cookieNamed(rec, "hpg_2fa_pending") != nil || passkeyLoginCookie(rec) != nil {
				t.Errorf("%s: expected denial before sign-in, status %d", role, rec.Code)
			}
			var reason string
			err := db.QueryRow(`SELECT json_extract(meta, '$.reason') FROM audit_log
				WHERE action = 'sso_jump.denied' AND user_id = ?`, uid).Scan(&reason)
			if err != nil || reason != "admin_blocked" {
				t.Errorf("%s: denial reason %q, err=%v", role, reason, err)
			}
		}
	})

	packageExec(t, db, store.UpsertSettingSQL(), "sso_jump.allow_admin_login", "1", 0)
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, role, totp_enabled, auth_epoch) VALUES
		(7, 'client@example.com', 'original', 'client', 1, 3),
		(8, 'admin@example.com', 'original', 'admin', 1, 3),
		(9, 'key@example.com', 'original', 'reseller', 0, 3)`)
	packageExec(t, db, "INSERT INTO clients (id, user_id, display_name) VALUES (42, 7, 'Client')")
	packageExec(t, db, store.UpsertSettingSQL(), "oidc.password_login_disabled", "1", 0)
	packageExec(t, db, "UPDATE users SET email_verified = 1 WHERE id = 9")
	wa, err := auth.NewWebAuthn("https://panel.example", "Panel")
	if err != nil {
		t.Fatal(err)
	}
	h.Passkeys = &PasskeyHandlers{DB: h.DB, RDB: rdb, Sessions: h.Sessions, Logger: h.Logger, WA: wa, Auth: h}
	key, cose := newLegacyKey(t)
	id := []byte("legacy-key")
	packageExec(t, db, `INSERT INTO webauthn_credentials (user_id, credential_id, public_key, attestation_type, aaguid, user_present, user_verified)
		VALUES (9, ?, ?, 'none', zeroblob(16), 1, 1)`, id, cose)
	finish := func(rec *httptest.ResponseRecorder) {
		t.Helper()
		ticket := passkeyLoginCookie(rec)
		if rec.Code != http.StatusForbidden || ticket == nil || cookieNamed(rec, "hpg_session") != nil ||
			cookieNamed(rec, "hpg_2fa_pending") != nil || !strings.Contains(rec.Body.String(), "allowCredentials") {
			t.Fatalf("expected only an account challenge, status %d", rec.Code)
		}
		challenge := strings.TrimPrefix(ticket.Name, "hpg_wa_login_")
		body := legacyKeyAssertion(t, key, challenge, id, 0x05)
		req := httptest.NewRequest(http.MethodPost, "https://panel.example/auth/passkey/login/finish", bytes.NewReader(body))
		req.AddCookie(ticket)
		done := httptest.NewRecorder()
		h.Passkeys.LoginFinish(done, req)
		if done.Code != http.StatusOK || cookieNamed(done, "hpg_session") == nil ||
			countRows(t, db, "SELECT COUNT(*) FROM webauthn_credentials WHERE last_passwordless_at IS NOT NULL") != 0 {
			t.Fatalf("legacy key completion: %d %s", done.Code, done.Body.String())
		}
	}
	h.Admin2FARequired = func() (bool, error) { return true, nil }

	for _, tc := range []struct {
		email    string
		userID   int64
		clientID int64
	}{
		{"client@example.com", 7, 42},
		{"admin@example.com", 8, 0},
		{"key@example.com", 9, 0},
	} {
		req, rec := jump(tc.email)
		pending := cookieNamed(rec, "hpg_2fa_pending")
		if tc.userID == 9 {
			finish(rec)
			if countRows(t, db, "SELECT COUNT(*) FROM audit_log WHERE user_id = 9 AND action = 'sso_jump.success'") != 1 {
				t.Fatal("jump lost its login method")
			}
			rec = httptest.NewRecorder()
			ctx := context.WithValue(t.Context(), oidcLoginKey{}, "settings")
			ident := providerIdentity{"oidc", "subject", tc.email, "issuer"}
			if _, ok := h.prepareProviderLogin(ctx, rec, req, 9, 3, "reseller", tc.email, ident, true); ok ||
				countRows(t, db, "SELECT COUNT(*) FROM oauth_identities") != 0 {
				t.Fatal("email match bypassed the challenge")
			}
			finish(rec)
			if countRows(t, db, "SELECT COUNT(*) FROM settings WHERE `key` = 'oidc.verified_login' AND value = 'settings'") != 1 {
				t.Fatal("missing OIDC confirmation after passkey login")
			}
			continue
		}
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/auth/2fa" ||
			pending == nil || cookieNamed(rec, "hpg_session") != nil {
			t.Fatalf("%s: expected only a challenge, status %d", tc.email, rec.Code)
		}
		req.AddCookie(pending)
		p, ok := h.readPending2FA(req)
		if !ok || p.UserID != tc.userID || p.ClientID != tc.clientID || p.Epoch != 3 || p.Via != "sso" {
			t.Fatalf("%s: unexpected pending challenge %+v", tc.email, p)
		}
		h.consumePending2FA(req)
	}
}

func TestResetVerifiesCurrentEmail(t *testing.T) {
	h, db := registerTestHandlers(t, "verify-reset.db")
	ctx := context.Background()
	const email = "owner@example.com"
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (7, ?, 'original', 'client')", email)
	if _, token, err := h.mailboxTokenIfDue(ctx, db, email); err != nil || token == "" {
		t.Fatalf("issue mailbox link: %v", err)
	}
	token, err := auth.CreateResetTokenIfDue(ctx, db, 7, email, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := h.resetPassword(ctx, db, token, "new-password"); err != nil {
		t.Fatal(err)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE email_verified = 1 AND password_set = 1") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM email_verifications") != 0 {
		t.Fatal("completed reset must verify email and retire pending links")
	}
}

func TestStaffPasswordEditPreservesOnlyUnchangedVerification(t *testing.T) {
	h, db := registerTestHandlers(t, "staff-email.db")
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, role, email_verified)
		VALUES (7, 'staff@example.com', 'original', 'admin', 1)`)
	admin := &AdminHandlers{DB: h.DB, Logger: h.Logger}
	router := chi.NewRouter()
	router.Post("/admin/users/{id}/edit", admin.UsersUpdate)
	for _, email := range []string{"staff@example.com", "changed@example.com"} {
		req := portalPost("/admin/users/7/edit", url.Values{
			"email": {email}, "full_name": {"Staff"}, "role": {"admin"}, "is_active": {"1"}, "password": {"replacement-password"},
		})
		router.ServeHTTP(httptest.NewRecorder(), req)
		var verified bool
		err := db.QueryRow("SELECT email_verified FROM users WHERE id = 7 AND email = ? AND password_set = 1", email).Scan(&verified)
		if err != nil || verified != (email == "staff@example.com") {
			t.Fatalf("email %q: verified=%t, err=%v", email, verified, err)
		}
	}
}

func TestAdminPasswordRequiresPasskey(t *testing.T) {
	h, db := registerTestHandlers(t, "admin-passkey.db")
	h.State = newLoginCSRFHandlers(t, "p").State
	h.Admin2FARequired = func() (bool, error) { return true, nil }
	const email, password = "staff@example.com", "staff-password"
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (7, ?, ?, 'admin')", email, hash)
	packageExec(t, db, "INSERT INTO webauthn_credentials (user_id, credential_id, public_key) VALUES (7, 'key', 'public')")
	if rec := submitPanelPassword(h, email, "wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status %d", rec.Code)
	}
	wa, err := auth.NewWebAuthn("https://panel.example", "Panel")
	if err != nil {
		t.Fatal(err)
	}
	h.Passkeys = &PasskeyHandlers{WA: wa, Logger: h.Logger, Sessions: &auth.Manager{}}
	if rec := submitPanelPassword(h, email, password); rec.Code != http.StatusForbidden ||
		passkeyLoginCookie(rec) != nil || cookieNamed(rec, "hpg_session") != nil ||
		strings.Contains(rec.Body.String(), "Promise.resolve(") {
		t.Fatal("missing challenge store must stop sign-in")
	}
	h.Passkeys = nil
	for _, role := range []string{"super_admin", "admin", "reseller"} {
		packageExec(t, db, "UPDATE users SET role = ?", role)
		rec := submitPanelPassword(h, email, password)
		if rec.Code != http.StatusForbidden || cookieNamed(rec, "hpg_session") != nil {
			t.Fatalf("%s: password-only status %d", role, rec.Code)
		}
		before, _, found := strings.Cut(rec.Body.String(), "Reset your password to recover access")
		if !found {
			t.Fatalf("%s: missing passkey recovery text", role)
		}
		// The separate "Forgot?" link also points to /auth/forgot.
		if start := strings.LastIndex(before, "<a "); start < 0 || !strings.Contains(before[start:], `href="/auth/forgot"`) {
			t.Fatalf("%s: recovery link must point to /auth/forgot", role)
		}
	}
	h.Admin2FARequired = func() (bool, error) { return false, errors.New("unavailable") }
	if rec := submitPanelPassword(h, email, password); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("policy error status %d", rec.Code)
	}
	t.Run("with session store", func(t *testing.T) {
		h.RDB = portalTestRedis(t)
		h.Sessions = auth.NewSessionManager(h.RDB, "hpg_session", false, "lax", time.Minute)
		h.Sessions.SetEpochSource(db)
		h.Admin2FARequired = func() (bool, error) { return false, nil }
		if rec := submitPanelPassword(h, email, password); cookieNamed(rec, "hpg_session") == nil {
			t.Fatalf("policy disabled: status %d", rec.Code)
		}
		h.Admin2FARequired = func() (bool, error) { return true, nil }
		packageExec(t, db, "UPDATE users SET totp_enabled = 1")
		rec := submitPanelPassword(h, email, password)
		pending := cookieNamed(rec, "hpg_2fa_pending")
		if pending == nil || cookieNamed(rec, "hpg_session") != nil {
			t.Fatal("expected TOTP challenge")
		}
		if pending.Secure || !pending.HttpOnly || pending.SameSite != http.SameSiteLaxMode {
			t.Fatal("pending cookie did not follow HTTP session policy")
		}
		packageExec(t, db, "UPDATE users SET role = 'admin', totp_enabled = 0")
		token, err := auth.CreateResetTokenIfDue(t.Context(), db, 7, email, "")
		if err != nil || token == "" {
			t.Fatalf("issue recovery link: %v", err)
		}
		const replacement = "replacement-password"
		rec = httptest.NewRecorder()
		h.ResetSubmit(rec, portalPost("/auth/reset", url.Values{
			"token": {token}, "password": {replacement}, "password_confirm": {replacement},
		}))
		if rec.Code != http.StatusSeeOther || cookieNamed(rec, "hpg_session") != nil ||
			countRows(t, db, "SELECT COUNT(*) FROM webauthn_credentials") != 0 {
			t.Fatal("recovery must retire the old passkey without signing in")
		}
		rec = submitPanelPassword(h, email, replacement)
		session := cookieNamed(rec, "hpg_session")
		if session == nil {
			t.Fatalf("enrollment required: status %d", rec.Code)
		}
		req := httptest.NewRequest(http.MethodGet, "/admin", nil)
		req.AddCookie(session)
		sess, err := h.Sessions.Load(t.Context(), req)
		if err != nil || sess == nil {
			t.Fatalf("load recovered session: %v", err)
		}
		guard := middleware.RequireAdmin2FA(h.DB, h.RDB, h.Admin2FARequired, 0)
		rec = httptest.NewRecorder()
		guard(http.NotFoundHandler()).ServeHTTP(rec, req.WithContext(middleware.ContextWithSession(req.Context(), sess)))
		if rec.Header().Get("Location") != "/admin/2fa/required" {
			t.Fatal("recovered account did not reach mandatory reenrollment")
		}
	})
}
