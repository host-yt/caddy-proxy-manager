package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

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

func TestProviderLoginChallenge(t *testing.T) {
	rdb := portalTestRedis(t)
	h, db := registerTestHandlers(t, "provider-challenge.db")
	h.RDB = rdb
	h.Sessions = auth.NewSessionManager(rdb, "hpg_session", true, "lax", time.Minute)
	h.Sessions.SetEpochSource(db)
	const email = "owner@example.com"
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, role, email_verified, totp_enabled)
		VALUES (7, ?, 'original', 'client', 1, 1)`, email)
	for _, provider := range []string{"github", "google", "oidc"} {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://panel.example/auth/"+provider+"/callback", nil)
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
