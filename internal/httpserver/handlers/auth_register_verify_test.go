package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

// registerTestHandlers opens a migrated SQLite copy and auth handlers on it.
func registerTestHandlers(t *testing.T, name string) (*AuthHandlers, *sql.DB) {
	t.Helper()
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tpls, err := view.LoadAuthTemplates()
	if err != nil {
		t.Fatal(err)
	}
	return &AuthHandlers{DB: func() *sql.DB { return db }, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Templates: tpls}, db
}

// The sign-up form must answer a taken address exactly like a free one.
func TestRegisterSubmitHidesExistingAccounts(t *testing.T) {
	h, db := registerTestHandlers(t, "register.db")
	// The per-IP limiter is package-global; another test may have used these IPs.
	registerRateMu.Lock()
	delete(registerRateMap, "192.0.2.10")
	delete(registerRateMap, "192.0.2.11")
	delete(registerRateMap, "192.0.2.12")
	registerRateMu.Unlock()
	for _, q := range []string{
		"INSERT INTO settings (`key`, value) VALUES ('auth.allow_self_registration', '1')",
		"INSERT INTO users (email, password_hash, role) VALUES ('taken@example.com', 'x', 'client')",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	submit := func(email, ip string) *httptest.ResponseRecorder {
		form := url.Values{"email": {email}, "password": {"long enough pw"}, "confirm_password": {"long enough pw"}}
		r := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = ip + ":1234"
		rec := httptest.NewRecorder()
		h.RegisterSubmit(rec, r)
		return rec
	}
	taken := submit("taken@example.com", "192.0.2.10")
	fresh := submit("fresh@example.com", "192.0.2.11")
	if taken.Code != fresh.Code || taken.Header().Get("Location") != fresh.Header().Get("Location") || taken.Body.String() != fresh.Body.String() {
		t.Fatalf("taken: %d %q, fresh: %d %q", taken.Code, taken.Header().Get("Location"), fresh.Code, fresh.Header().Get("Location"))
	}
	if fresh.Code != http.StatusSeeOther {
		t.Fatalf("fresh registration: status %d", fresh.Code)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE email = 'fresh@example.com' AND password_set = 0 AND password_hash = ''") != 1 {
		t.Fatal("password set before confirmation")
	}
	packageExec(t, db, "UPDATE email_verifications SET email = NULL")
	if retry := submit("fresh@example.com", "192.0.2.12"); retry.Code != http.StatusSeeOther ||
		countRows(t, db, "SELECT COUNT(*) FROM email_verifications WHERE email = 'fresh@example.com'") != 1 {
		t.Fatal("pending registration did not receive a new link")
	}
}

func signupToken(t *testing.T, h *AuthHandlers, uid int64, email string) string {
	t.Helper()
	// These fixtures insert users directly instead of going through RegisterSubmit.
	packageExec(t, h.DB(), "UPDATE users SET signup_pending = 1 WHERE id = ? AND is_active = 0", uid)
	ctx := context.Background()
	tx, err := h.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackLoginTx(tx, h.Logger)
	token, err := createEmailVerifyToken(ctx, tx, uid, email, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return token
}

func confirmSignup(h *AuthHandlers, token, password string) *httptest.ResponseRecorder {
	form := url.Values{"token": {token}, "password": {password}, "password_confirm": {password}}
	r := httptest.NewRequest(http.MethodPost, "/auth/verify", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.VerifyEmailSubmit(rec, r)
	return rec
}

func TestClientsBulkActivatePreservesPendingSignups(t *testing.T) {
	h, db := registerTestHandlers(t, "bulk-signup.db")
	admin := limitedAdminHandlers(db)
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, role, is_active, email_verified) VALUES
		(?, 'admin@example.com', 'original', 'admin', 1, 1),
		(7, 'pending@example.com', '', 'client', 0, 0),
		(8, 'expired@example.com', 'legacy', 'client', 0, 0),
		(9, 'invited@example.com', 'placeholder', 'client', 1, 0),
		(10, 'sso@example.com', '', 'client', 0, 1),
		(11, 'active@example.com', 'original', 'client', 1, 1)`, platformSess.UserID)
	packageExec(t, db, `INSERT INTO clients (id, user_id, display_name) VALUES
		(70, 7, 'Pending'), (80, 8, 'Expired'), (90, 9, 'Invited'), (100, 10, 'SSO'), (110, 11, 'Active')`)
	token := signupToken(t, h, 7, "pending@example.com")
	signupToken(t, h, 8, "expired@example.com")
	packageExec(t, db, "UPDATE email_verifications SET expires_at = '2000-01-01' WHERE user_id = 8")
	if _, link, err := h.mailboxTokenIfDue(t.Context(), db, "invited@example.com"); err != nil || link == "" {
		t.Fatalf("issue mailbox link: %v", err)
	}
	packageExec(t, db, "UPDATE users SET is_active = 0, auth_epoch = 1 WHERE id = 9")

	rec := packagePost(admin.ClientsBulk, platformSess, "", url.Values{
		"action": {"activate"}, "ids": {"70", "80", "90", "100", "110"},
	})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "flash=3+") {
		t.Fatalf("expected three successes including the active client, got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if !strings.Contains(rec.Header().Get("Location"), "err=2+") {
		t.Fatalf("expected two failures in %q", rec.Header().Get("Location"))
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE id IN (7, 8) AND is_active = 0 AND email_verified = 0") != 2 ||
		countRows(t, db, "SELECT COUNT(*) FROM users WHERE id IN (9, 10) AND is_active = 1") != 2 {
		t.Fatal("only the invited and SSO clients should have been reactivated")
	}
	confirmSignup(h, token, "chosen-password")
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE id = 7 AND is_active = 1 AND email_verified = 1 AND password_set = 1") != 1 {
		t.Fatal("the original signup link must still set the password and activate the account")
	}
}

func TestUsersTogglePreservesPendingSignup(t *testing.T) {
	h, db := registerTestHandlers(t, "toggle-signup.db")
	admin := limitedAdminHandlers(db)
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, role, is_active) VALUES
		(?, 'admin@example.com', 'original', 'admin', 1),
		(7, 'pending@example.com', '', 'client', 0)`, platformSess.UserID)
	token := signupToken(t, h, 7, "pending@example.com")

	rec := packagePost(admin.UsersToggle, platformSess, "7", nil)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "pending") ||
		countRows(t, db, "SELECT COUNT(*) FROM users WHERE id = 7 AND is_active = 0 AND auth_epoch = 0") != 1 {
		t.Fatal("a refused toggle must leave the pending signup and its epoch unchanged")
	}
	confirmSignup(h, token, "chosen-password")
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE id = 7 AND is_active = 1 AND email_verified = 1 AND password_set = 1") != 1 {
		t.Fatal("the original link must still complete signup")
	}
}

func submitRegistration(h *AuthHandlers, email string) *httptest.ResponseRecorder {
	req := portalPost("/auth/register", url.Values{"email": {email}})
	req.RemoteAddr = "" // Skip the package-wide per-IP limiter.
	rec := httptest.NewRecorder()
	h.RegisterSubmit(rec, req)
	return rec
}

func TestRegisterRenewsSignupAfterEmailEdit(t *testing.T) {
	for _, source := range []string{"admin", "api"} {
		t.Run(source, func(t *testing.T) {
			h, db := registerTestHandlers(t, "edit-signup.db")
			db.SetMaxOpenConns(1)
			admin := limitedAdminHandlers(db)
			packageExec(t, db, store.UpsertSettingSQL(), "auth.allow_self_registration", "1", 0)
			packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (?, 'admin@example.com', 'original', 'admin')", platformSess.UserID)
			const oldEmail, newEmail = "old@example.com", "new@example.com"
			if rec := submitRegistration(h, oldEmail); rec.Code != http.StatusSeeOther {
				t.Fatalf("signup status %d", rec.Code)
			}
			var uid, cid string
			if err := db.QueryRow(`SELECT u.id, c.id FROM users u JOIN clients c ON c.user_id = u.id
				WHERE u.email = ? AND u.signup_pending = 1`, oldEmail).Scan(&uid, &cid); err != nil {
				t.Fatal(err)
			}
			if source == "admin" {
				rec := packagePost(admin.ClientsUpdate, platformSess, cid, url.Values{"display_name": {"Pending"}, "email": {newEmail}})
				if rec.Code != http.StatusSeeOther || strings.Contains(rec.Header().Get("Location"), "err=") {
					t.Fatalf("admin edit: %d %s", rec.Code, rec.Header().Get("Location"))
				}
			} else {
				api := &APIHandlers{DB: h.DB, Logger: h.Logger}
				router := chi.NewRouter()
				router.Patch("/api/v1/clients/{id}", api.ClientUpdate)
				req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/"+cid, strings.NewReader(`{"email":"`+newEmail+`"}`))
				caller := &middleware.APICaller{UserID: platformSess.UserID, Role: platformSess.Role}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req.WithContext(middleware.ContextWithAPICaller(req.Context(), caller)))
				if rec.Code != http.StatusOK {
					t.Fatalf("API edit: %d %s", rec.Code, rec.Body.String())
				}
			}
			if countRows(t, db, "SELECT COUNT(*) FROM email_verifications") != 0 {
				t.Fatal("email edit retained a link to the old address")
			}
			packagePost(admin.ClientsBulk, platformSess, "", url.Values{"action": {"activate"}, "ids": {cid}})
			if rec := packagePost(admin.UsersToggle, platformSess, uid, nil); !strings.Contains(rec.Header().Get("Location"), "pending") {
				t.Fatal("pending signup lost its activation guard between links")
			}
			rec := submitRegistration(h, newEmail)
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != registerDoneURL ||
				countRows(t, db, "SELECT COUNT(*) FROM users WHERE role = 'client'") != 1 {
				t.Fatal("registration did not renew the original account")
			}
			const renewed = "edited-signup-token"
			packageExec(t, db, `UPDATE email_verifications SET token_hash = ?
				WHERE user_id = ? AND email = ? AND active_epoch IS NULL`,
				fmt.Sprintf("%x", sha256.Sum256([]byte(renewed))), uid, newEmail)
			confirmSignup(h, renewed, "chosen-password")
			if countRows(t, db, `SELECT COUNT(*) FROM users WHERE email = 'new@example.com' AND signup_pending = 0
				AND email_verified = 1 AND password_set = 1 AND is_active = 0 AND auth_epoch = 1`) != 1 {
				t.Fatal("renewed link must confirm the new address and respect the changed epoch")
			}
			packagePost(admin.UsersToggle, platformSess, uid, nil)
			if countRows(t, db, "SELECT COUNT(*) FROM users WHERE role = 'client' AND is_active = 1") != 1 {
				t.Fatal("confirmed signup could not be activated")
			}
		})
	}
}

func TestRegisterRenewsSuspendedSignup(t *testing.T) {
	for _, tc := range []struct {
		name       string
		invalidate string
	}{
		{"expired", "UPDATE email_verifications SET expires_at = '2000-01-01' WHERE user_id = 7"},
		{"before migration 00178", "UPDATE email_verifications SET email = NULL WHERE user_id = 7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, db := registerTestHandlers(t, "renew-suspended.db")
			admin := limitedAdminHandlers(db)
			const email = "pending@example.com"
			packageExec(t, db, store.UpsertSettingSQL(), "auth.allow_self_registration", "1", 0)
			packageExec(t, db, `INSERT INTO users (id, email, password_hash, role, is_active) VALUES
				(?, 'admin@example.com', 'original', 'admin', 1),
				(7, ?, '', 'client', 0)`, platformSess.UserID, email)
			packageExec(t, db, "INSERT INTO clients (id, user_id, display_name) VALUES (70, 7, 'Pending')")
			signupToken(t, h, 7, email)
			packagePost(admin.ClientsBulk, platformSess, "", url.Values{"action": {"suspend"}, "ids": {"70"}})
			packageExec(t, db, tc.invalidate)

			rec := submitRegistration(h, email)
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != registerDoneURL ||
				countRows(t, db, "SELECT COUNT(*) FROM users WHERE id = 7 AND is_active = 0 AND auth_epoch = 1 AND password_set = 0") != 1 {
				t.Fatal("renewal must leave the pending signup suspended")
			}
			if countRows(t, db, "SELECT COUNT(*) FROM email_verifications WHERE user_id = 7 AND active_epoch IS NULL") != 2 {
				t.Fatal("expected a replacement signup link")
			}
			// Only the hash is stored. Substitute a known token on the renewed row.
			const renewed = "renewed-signup-token"
			packageExec(t, db, `UPDATE email_verifications SET token_hash = ?
				WHERE user_id = 7 AND email = ? AND expires_at > NOW() AND active_epoch IS NULL AND used_at IS NULL`,
				fmt.Sprintf("%x", sha256.Sum256([]byte(renewed))), email)
			confirmSignup(h, renewed, "chosen-password")
			if countRows(t, db, `SELECT COUNT(*) FROM users WHERE id = 7 AND email_verified = 1
				AND password_set = 1 AND is_active = 0 AND auth_epoch = 1`) != 1 {
				t.Fatal("renewed link must set the password without lifting suspension")
			}
			packagePost(admin.UsersToggle, platformSess, "7", nil)
			if countRows(t, db, "SELECT COUNT(*) FROM users WHERE id = 7 AND is_active = 1 AND auth_epoch = 2") != 1 {
				t.Fatal("admin could not reactivate the confirmed account")
			}
		})
	}
}

func TestVerifyEmailKeepsSuspension(t *testing.T) {
	h, db := registerTestHandlers(t, "verify-email.db")
	const initial, chosen = "first-password", "chosen-password"
	original, err := auth.HashPassword(initial)
	if err != nil {
		t.Fatal(err)
	}
	for _, suspend := range []bool{false, true} {
		t.Run(fmt.Sprintf("suspended=%t", suspend), func(t *testing.T) {
			email := fmt.Sprintf("signup-%t@example.com", suspend)
			res, err := db.Exec(`INSERT INTO users (email, password_hash, role, is_active, email_verified)
				VALUES (?, ?, 'client', 0, 0)`, email, original)
			if err != nil {
				t.Fatal(err)
			}
			uid, err := res.LastInsertId()
			if err != nil {
				t.Fatal(err)
			}
			token := signupToken(t, h, uid, email)
			sibling := signupToken(t, h, uid, email)
			if suspend {
				packageExec(t, db, "UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?", uid)
			}
			rec := httptest.NewRecorder()
			h.VerifyEmail(rec, httptest.NewRequest(http.MethodGet, "/auth/verify?token="+url.QueryEscape(token), nil))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `action="/auth/verify"`) ||
				!strings.Contains(rec.Body.String(), token) {
				t.Fatal("missing verification form")
			}
			if confirmSignup(h, token, "").Code != http.StatusBadRequest ||
				countRows(t, db, "SELECT COUNT(*) FROM email_verifications WHERE used_at IS NULL") != 2 ||
				countRows(t, db, "SELECT COUNT(*) FROM users WHERE email_verified = 0 AND is_active = 0") != 1 {
				t.Fatal("confirmation requires a password")
			}
			if got := confirmSignup(h, token, chosen); got.Code != http.StatusSeeOther {
				t.Fatalf("confirmation status %d", got.Code)
			}
			for _, used := range []string{token, sibling} {
				if !strings.Contains(confirmSignup(h, used, initial).Header().Get("Location"), "invalid") {
					t.Fatal("accepted a retired token")
				}
			}
			var active, verified, set bool
			var hash string
			if err := db.QueryRow(`SELECT is_active, email_verified, password_set, password_hash FROM users WHERE id = ?`, uid).
				Scan(&active, &verified, &set, &hash); err != nil {
				t.Fatal(err)
			}
			if !verified || active == suspend || !set || auth.VerifyPassword(hash, chosen) != nil || auth.VerifyPassword(hash, initial) == nil {
				t.Fatalf("unexpected confirmation: active=%t verified=%t set=%t", active, verified, set)
			}
		})
	}
}

func TestVerifyEmailRequiresOriginalDestination(t *testing.T) {
	h, db := registerTestHandlers(t, "verify-destination.db")
	db.SetMaxOpenConns(1)
	packageExec(t, db, "PRAGMA foreign_keys = ON")
	const insert = "INSERT INTO users (id, email, password_hash, role, is_active) VALUES (7, ?, '', 'client', 0)"
	packageExec(t, db, insert, "old@example.com")
	old := signupToken(t, h, 7, "old@example.com")
	packageExec(t, db, "DELETE FROM users WHERE id = 7")
	packageExec(t, db, insert, "new@example.com")
	legacy := signupToken(t, h, 7, "new@example.com")
	packageExec(t, db, "UPDATE email_verifications SET email = NULL WHERE email = 'new@example.com'")
	for _, tok := range []string{old, legacy} {
		if !strings.Contains(confirmSignup(h, tok, "chosen-password").Header().Get("Location"), "invalid") ||
			countRows(t, db, "SELECT COUNT(*) FROM users WHERE is_active = 0 AND email_verified = 0") != 1 {
			t.Fatal("accepted a link without a matching address")
		}
	}
	packageExec(t, db, store.UpsertSettingSQL(), "auth.allow_self_registration", "0", 0)
	page := httptest.NewRecorder()
	h.LoginPage(page, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	if !strings.Contains(page.Body.String(), `href="/auth/forgot?verify=1"`) {
		t.Fatal("no renewal path with closed registration")
	}
	dst, fresh, err := h.mailboxTokenIfDue(t.Context(), db, "new@example.com")
	if err != nil || dst != "new@example.com" || fresh == "" || strings.HasPrefix(fresh, mailboxTokenPrefix) {
		t.Fatalf("signup renewal with closed registration: %q, %v", dst, err)
	}
	if _, retry, err := h.mailboxTokenIfDue(t.Context(), db, dst); err != nil || retry != "" {
		t.Fatalf("renewal cooldown: %v", err)
	}
	confirmSignup(h, fresh, "chosen-password")
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE is_active = 1 AND email_verified = 1") != 1 {
		t.Fatal("fresh link failed")
	}
}

func TestVerifyEmailRetryAfterRollback(t *testing.T) {
	h, db := registerTestHandlers(t, "verify-retry.db")
	db.SetMaxOpenConns(1)
	const email = "signup@example.com"
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role, is_active) VALUES (7, ?, '', 'client', 0)", email)
	token := signupToken(t, h, 7, email)
	packageExec(t, db, `CREATE TRIGGER fail_verify BEFORE UPDATE OF used_at ON email_verifications
		BEGIN SELECT RAISE(ABORT, 'retry'); END`)
	confirmSignup(h, token, "first-password")
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE email_verified = 0 AND is_active = 0 AND password_set = 0") != 1 {
		t.Fatal("partial confirmation persisted")
	}
	packageExec(t, db, "DROP TRIGGER fail_verify")
	results := make(chan string, 2)
	for range 2 {
		go func() {
			results <- confirmSignup(h, token, "chosen-password").Header().Get("Location")
		}()
	}
	first, second := <-results, <-results
	if strings.Contains(first, "invalid") == strings.Contains(second, "invalid") ||
		countRows(t, db, "SELECT COUNT(*) FROM users WHERE email_verified = 1 AND is_active = 1 AND password_set = 1") != 1 {
		t.Fatalf("concurrent confirmation redirects %q, %q", first, second)
	}
}

func TestMailboxRequestInSSOOnlyMode(t *testing.T) {
	h, db := registerTestHandlers(t, "mailbox-request.db")
	db.SetMaxOpenConns(1)
	packageExec(t, db, store.UpsertSettingSQL(), "oidc.password_login_disabled", "1", 0)
	packageExec(t, db, `INSERT INTO users (email, password_hash, role, is_active, email_verified) VALUES
		('active@example.com', 'original', 'client', 1, 0),
		('pending@example.com', '', 'client', 0, 0),
		('verified@example.com', '', 'client', 1, 1)`)
	var log bytes.Buffer
	h.Mailer = &mail.Mailer{Logger: slog.New(slog.NewTextHandler(&log, nil))}
	rec := httptest.NewRecorder()
	h.LoginPage(rec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	if !strings.Contains(rec.Body.String(), `href="/auth/forgot?verify=1"`) {
		t.Fatal("missing verification link on SSO-only login")
	}
	const path = "/auth/forgot?verify=1"
	rec = httptest.NewRecorder()
	h.ForgotPage(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if !strings.Contains(rec.Body.String(), `action="/auth/forgot?verify=1"`) || !strings.Contains(rec.Body.String(), "Send verification link") {
		t.Fatal("missing mailbox request form")
	}
	var response string
	for _, address := range []string{"active", "active", "pending", "verified", "unknown"} {
		rec = httptest.NewRecorder()
		h.ForgotSubmit(rec, portalPost(path, url.Values{"email": {address + "@example.com"}}))
		waitForResetMail(t)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "check your email") ||
			(response != "" && response != rec.Body.String()) {
			t.Fatalf("unexpected verification response for %s", address)
		}
		response = rec.Body.String()
	}
	if strings.Count(log.String(), "email skipped") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM email_verifications WHERE email = 'active@example.com' AND active_epoch = 0") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM password_resets") != 0 {
		t.Fatal("expected only one mailbox link")
	}
}

func confirmMailbox(h *AuthHandlers, token string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.VerifyEmailSubmit(rec, portalPost("/auth/verify", url.Values{"token": {token}}))
	return rec
}

func TestMailboxVerificationAllowsFirstProviderLogin(t *testing.T) {
	for _, provider := range []string{"google", "github"} {
		t.Run(provider, func(t *testing.T) {
			h, db := registerTestHandlers(t, "mailbox.db")
			const email = "active@example.com"
			packageExec(t, db, store.UpsertSettingSQL(), "oidc.password_login_disabled", "1", 0)
			packageExec(t, db, `INSERT INTO users (id, email, password_hash, password_set, role, auth_epoch)
				VALUES (7, ?, 'original', 1, 'client', 3)`, email)
			ctx := t.Context()
			ident := providerIdentity{provider, "subject", email, provider}
			if _, err := h.saveProviderIdentity(ctx, 7, 3, ident, true, nil); err != errLocalEmailUnverified {
				t.Fatalf("before confirmation: %v", err)
			}
			dst, token, err := h.mailboxTokenIfDue(ctx, db, email)
			if err != nil || token == "" || dst != email {
				t.Fatalf("mailbox link: destination %q, err %v", dst, err)
			}
			rec := httptest.NewRecorder()
			h.VerifyEmail(rec, httptest.NewRequest(http.MethodGet, "/auth/verify?token="+token, nil))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `action="/auth/verify"`) ||
				strings.Contains(rec.Body.String(), `type="password"`) || !strings.Contains(rec.Body.String(), token) ||
				countRows(t, db, "SELECT COUNT(*) FROM users WHERE email_verified = 0") != 1 {
				t.Fatal("GET must only display the mailbox confirmation form")
			}
			if !strings.Contains(confirmSignup(h, strings.TrimPrefix(token, mailboxTokenPrefix), "changed-password").Header().Get("Location"), "invalid") {
				t.Fatal("mailbox link accepted as signup")
			}
			rec = confirmMailbox(h, token)
			if rec.Code != http.StatusSeeOther || cookieNamed(rec, "hpg_session") != nil ||
				countRows(t, db, "SELECT COUNT(*) FROM users WHERE email_verified = 1 AND is_active = 1 AND password_hash = 'original' AND password_set = 1 AND auth_epoch = 3") != 1 ||
				countRows(t, db, "SELECT COUNT(*) FROM oauth_identities") != 0 {
				t.Fatal("confirmation must only verify the current address")
			}
			if !strings.Contains(confirmMailbox(h, token).Header().Get("Location"), "invalid") {
				t.Fatal("mailbox link reused")
			}
			if _, err := h.saveProviderIdentity(ctx, 7, 3, ident, true, nil); err != nil {
				t.Fatalf("after confirmation: %v", err)
			}
		})
	}
}

func TestMailboxVerificationRetry(t *testing.T) {
	h, db := registerTestHandlers(t, "mailbox-retry.db")
	const email = "retry@example.com"
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (7, ?, 'original', 'client')", email)
	issue := func() string {
		t.Helper()
		_, token, err := h.mailboxTokenIfDue(t.Context(), db, email)
		if err != nil || token == "" {
			t.Fatalf("issue link: %v", err)
		}
		return token
	}
	first := issue()
	packageExec(t, db, "UPDATE email_verifications SET created_at = '2000-01-01'")
	second := issue()
	packageExec(t, db, `CREATE TRIGGER fail_verify BEFORE UPDATE OF used_at ON email_verifications
		BEGIN SELECT RAISE(ABORT, 'retry'); END`)
	confirmMailbox(h, first)
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE email_verified = 0") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM email_verifications WHERE used_at IS NULL") != 2 {
		t.Fatal("partial mailbox confirmation persisted")
	}
	packageExec(t, db, "DROP TRIGGER fail_verify")
	// Supplying password fields with a mailbox proof cannot change credentials.
	confirmSignup(h, first, "changed-password")
	if countRows(t, db, "SELECT COUNT(*) FROM users WHERE email_verified = 1 AND password_hash = 'original'") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM email_verifications WHERE used_at IS NULL") != 0 ||
		!strings.Contains(confirmMailbox(h, second).Header().Get("Location"), "invalid") {
		t.Fatal("retry must verify the address and retire both links")
	}
}

func TestMailboxVerificationRejectsStaleLinks(t *testing.T) {
	h, db := registerTestHandlers(t, "mailbox-stale.db")
	const email = "client@example.com"
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (7, ?, 'original', 'client')", email)
	for _, change := range []string{
		"UPDATE users SET is_active = 0",
		"UPDATE users SET auth_epoch = auth_epoch + 1",
		"UPDATE users SET email = 'other@example.com'",
		"UPDATE email_verifications SET expires_at = '2000-01-01'",
	} {
		packageExec(t, db, "UPDATE users SET email = ?, is_active = 1", email)
		packageExec(t, db, "UPDATE email_verifications SET created_at = '2000-01-01'")
		_, token, err := h.mailboxTokenIfDue(t.Context(), db, email)
		if token == "" || err != nil {
			t.Fatalf("issue link: %v", err)
		}
		packageExec(t, db, change)
		if !strings.Contains(confirmMailbox(h, token).Header().Get("Location"), "invalid") ||
			!strings.Contains(confirmSignup(h, strings.TrimPrefix(token, mailboxTokenPrefix), "changed-password").Header().Get("Location"), "invalid") ||
			countRows(t, db, "SELECT COUNT(*) FROM users WHERE email_verified = 0 AND password_hash = 'original'") != 1 {
			t.Fatalf("accepted stale link after %s", change)
		}
	}
	if !strings.Contains(confirmMailbox(h, mailboxTokenPrefix+signupToken(t, h, 7, email)).Header().Get("Location"), "invalid") {
		t.Fatal("signup link verified an active account")
	}
}
