package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func loginMethodForm(path string, form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func TestRecoveryRemovesSignIns(t *testing.T) {
	for _, path := range []string{"reset", "staff"} {
		t.Run(path, func(t *testing.T) {
			h, db := registerTestHandlers(t, "methods.db")
			db.SetMaxOpenConns(1)
			ctx := t.Context()
			const email = "one@example.test"
			const password = "updated test password"
			const policy = "oidc.password_login_disabled"
			role := "client"
			if path == "staff" {
				role = "admin"
			}
			packageExec(t, db, `INSERT INTO users (id, email, password_hash, password_set, role, has_passkey) VALUES
				(1, ?, 'old', 0, ?, 1), (2, 'two@example.test', 'other', 0, 'client', 1)`, email, role)
			for _, id := range []int64{1, 2} {
				packageExec(t, db, "INSERT INTO webauthn_credentials (user_id, credential_id, public_key) VALUES (?, ?, ?)", id, []byte(itoa64(id)), []byte("key"))
				if err := SaveIdentity(ctx, db, id, "oidc", itoa64(id), "", "issuer"); err != nil {
					t.Fatal(err)
				}
			}
			binding, err := auth.SessionBinding(ctx, db, 1, 0, email)
			if err != nil {
				t.Fatal(err)
			}
			sess := &auth.Session{UserID: 1, Binding: binding}
			token, err := auth.CreateResetToken(ctx, db, 1, "")
			if err != nil {
				t.Fatal(err)
			}
			submit := func(newRole, pw string) *httptest.ResponseRecorder {
				if path == "staff" {
					return packagePost(limitedAdminHandlers(db).UsersUpdate, platformSess, "1", url.Values{
						"email": {email}, "full_name": {"One"}, "role": {newRole}, "is_active": {"1"}, "password": {pw},
					})
				}
				rec := httptest.NewRecorder()
				h.ResetSubmit(rec, loginMethodForm("/auth/reset", url.Values{
					"token": {token}, "password": {pw}, "password_confirm": {pw},
				}))
				return rec
			}
			checkIntact := func() {
				t.Helper()
				var intact int
				err := db.QueryRow(`SELECT COUNT(*) FROM users WHERE id=1 AND role=? AND password_hash='old'
					AND password_set=0 AND auth_epoch=0 AND has_passkey=1
					AND EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id=1)
					AND EXISTS (SELECT 1 FROM oauth_identities WHERE user_id=1)
					AND EXISTS (SELECT 1 FROM password_resets WHERE user_id=1 AND used_at IS NULL)`, role).Scan(&intact)
				if err != nil || intact != 1 {
					t.Fatalf("account or reset link changed before recovery: %v", err)
				}
			}
			packageExec(t, db, store.UpsertSettingSQL(), policy, "1", 0)
			// Policy follows the resulting role, including a demotion to support.
			rec := submit("support", password)
			if path == "staff" {
				if !strings.Contains(rec.Header().Get("Location"), "err=Password+login+is+disabled") {
					t.Fatalf("missing staff warning: %s", rec.Header().Get("Location"))
				}
				checkIntact()
				submit(role, "")
			} else {
				if rec.Code != http.StatusForbidden {
					t.Fatalf("SSO-only reset: %d", rec.Code)
				}
				checkIntact()
				packageExec(t, db, store.UpsertSettingSQL(), policy, "0", 0)
				packageExec(t, db, "CREATE TRIGGER hold_identity BEFORE DELETE ON oauth_identities BEGIN SELECT RAISE(ABORT, 'busy'); END")
				if got := submit(role, password); got.Code != http.StatusInternalServerError {
					t.Fatalf("failed reset: %d", got.Code)
				}
				packageExec(t, db, "DROP TRIGGER hold_identity")
			}
			checkIntact()
			if got := submit(role, password); got.Code != http.StatusSeeOther {
				t.Fatalf("retry: %d", got.Code)
			}
			if countRows(t, db, "SELECT COUNT(*) FROM users WHERE id=1 AND password_set=1 AND auth_epoch=1 AND has_passkey=0") != 1 ||
				countRows(t, db, "SELECT COUNT(*) FROM password_resets WHERE used_at IS NULL") != 0 {
				t.Fatal("password replacement did not retire the previous login")
			}
			for _, table := range []string{"webauthn_credentials", "oauth_identities"} {
				if countRows(t, db, "SELECT COUNT(*) FROM "+table+" WHERE user_id=1") != 0 ||
					countRows(t, db, "SELECT COUNT(*) FROM "+table+" WHERE user_id=2") != 1 {
					t.Fatalf("wrong remaining sign-ins in %s", table)
				}
			}
			cred := &webauthn.Credential{ID: []byte("late"), PublicKey: []byte("key")}
			if _, err := sess.SaveCredential(ctx, db, cred, "late"); !errors.Is(err, auth.ErrUserGone) {
				t.Fatalf("stale registration: %v", err)
			}
			if _, err := h.saveProviderIdentity(ctx, 1, 0, providerIdentity{"oidc", "1", "", "issuer"}, false, nil); err == nil {
				t.Fatal("stale login accepted")
			}
		})
	}
}

func TestFirstProviderByEmailRetiresLocalCredentials(t *testing.T) {
	for _, provider := range []string{"oidc", "github", "google"} {
		t.Run(provider, func(t *testing.T) {
			h, db := registerTestHandlers(t, "first-provider.db")
			h.State = newLoginCSRFHandlers(t, "s").State
			ctx := t.Context()
			hash, err := auth.HashPassword(portalTestPassword)
			if err != nil {
				t.Fatal(err)
			}
			const email = "client@example.test"
			packageExec(t, db, `INSERT INTO users (id, email, password_hash, role, password_set, email_verified, has_passkey)
				VALUES (1, ?, ?, 'client', 1, 1, 1)`, email, hash)
			packageExec(t, db, "INSERT INTO webauthn_credentials (user_id, credential_id, public_key) VALUES (1, ?, ?)", []byte("id"), []byte("key"))
			key, _, _, err := auth.CreateAPIKey(ctx, db, 1, "old", "client:read")
			if err != nil {
				t.Fatal(err)
			}
			binding, err := auth.SessionBinding(ctx, db, 1, 0, email)
			if err != nil {
				t.Fatal(err)
			}
			ident := providerIdentity{provider, "subject", email, provider}
			packageExec(t, db, "CREATE TRIGGER hold_link BEFORE INSERT ON oauth_identities BEGIN SELECT RAISE(ABORT, 'busy'); END")
			if _, err := h.saveProviderIdentity(ctx, 1, 0, ident, true, nil); err == nil {
				t.Fatal("failed link accepted")
			}
			if ok, err := auth.SessionValid(ctx, db, 1, 0, binding); err != nil || !ok {
				t.Fatalf("session after rollback: %v %v", ok, err)
			}
			packageExec(t, db, "DROP TRIGGER hold_link")
			epoch, err := h.saveProviderIdentity(ctx, 1, 0, ident, true, nil)
			if err != nil || epoch != 1 {
				t.Fatalf("first link: epoch=%d err=%v", epoch, err)
			}
			if ok, err := auth.SessionValid(ctx, db, 1, 0, binding); err != nil || ok {
				t.Fatalf("old session: %v %v", ok, err)
			}
			if _, _, _, _, err := auth.VerifyAPIKey(ctx, db, key, ""); !errors.Is(err, auth.ErrAPIKeyInvalid) {
				t.Fatalf("old API key: %v", err)
			}
			if got := submitPanelPassword(h, email, portalTestPassword); got.Code != http.StatusUnauthorized {
				t.Fatalf("old password returned %d", got.Code)
			}
			var flags int
			if err := db.QueryRow("SELECT password_set + has_passkey + (SELECT COUNT(*) FROM webauthn_credentials) FROM users WHERE id = 1").Scan(&flags); err != nil || flags != 0 {
				t.Fatalf("local login methods: %d %v", flags, err)
			}
			if next, err := h.saveProviderIdentity(ctx, 1, epoch, ident, false, nil); err != nil || next != epoch {
				t.Fatalf("returning sign-in: epoch=%d err=%v", next, err)
			}
		})
	}
}

func TestAddressEditRetiresLinks(t *testing.T) {
	for _, writer := range []string{"clients", "api", "staff"} {
		t.Run(writer, func(t *testing.T) {
			db := mtlsTLSEditDB(t)
			ctx := t.Context()
			admin := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: discardLoggerWP3()}
			api := &APIHandlers{DB: admin.DB, Logger: admin.Logger}
			router := chi.NewRouter()
			router.Post("/clients/{id}", admin.ClientsUpdate)
			router.Post("/staff/{id}", admin.UsersUpdate)
			router.Patch("/api/{id}", api.ClientUpdate)
			if writer == "staff" {
				packageExec(t, db, "UPDATE users SET role = 'support' WHERE id = 1")
			}
			for _, email := range []string{"a@b.c", "new@example.test"} {
				token, err := auth.CreateResetToken(ctx, db, 1, "")
				if err != nil {
					t.Fatal(err)
				}
				r := loginMethodForm("/"+writer+"/1", url.Values{
					"email": {email}, "display_name": {"A"}, "full_name": {"A"}, "role": {"support"}, "is_active": {"1"},
				})
				if writer == "api" {
					r = httptest.NewRequest(http.MethodPatch, "/api/1", strings.NewReader(`{"email":"`+email+`"}`))
					r = r.WithContext(middleware.ContextWithAPICaller(ctx, &middleware.APICaller{UserID: 2, Role: "admin"}))
				}
				router.ServeHTTP(httptest.NewRecorder(), r.WithContext(middleware.ContextWithSession(r.Context(), platformSess)))
				var stored string
				var epoch int64
				if err := db.QueryRow("SELECT email, auth_epoch FROM users WHERE id = 1").Scan(&stored, &epoch); err != nil || stored != email {
					t.Fatalf("stored address: %q %v", stored, err)
				}
				_, err = auth.ConsumeResetToken(ctx, db, token)
				if email == "a@b.c" {
					if err != nil || epoch != 0 {
						t.Fatalf("unchanged address: epoch=%d err=%v", epoch, err)
					}
				} else if !errors.Is(err, auth.ErrResetTokenInvalid) || epoch != 1 {
					t.Fatalf("changed address: epoch=%d err=%v", epoch, err)
				}
			}
			packageExec(t, db, "DELETE FROM password_resets")
			if token, err := auth.CreateResetTokenIfDue(ctx, db, 1, "a@b.c", ""); err != nil || token != "" {
				t.Fatalf("stale delivery: issued=%v err=%v", token != "", err)
			}
		})
	}
}

func TestTrustTokenScope(t *testing.T) {
	h := newLoginCSRFHandlers(t, "t")
	exp := time.Now().Add(time.Hour).Unix()
	payload := "7|" + itoa64(exp)
	for _, scope := range []string{"", "route"} {
		state := h.State
		if scope != "" {
			state = state.Scoped(scope)
		}
		ciphertext, err := state.Encrypt(payload)
		if err != nil || h.verifyTrustToken(ciphertext, 7, 0, 0) {
			t.Fatalf("scope %q: %v", scope, err)
		}
	}
	token, err := h.signTrustToken(7, 2, 3, exp)
	if err != nil || !h.verifyTrustToken(token, 7, 2, 3) {
		t.Fatalf("valid trust: %v", err)
	}
	if h.verifyTrustToken(token, 8, 2, 3) || h.verifyTrustToken(token, 7, 3, 3) ||
		h.verifyTrustToken(token, 7, 2, 4) || h.verifyTrustToken(token+"x", 7, 2, 3) {
		t.Fatal("changed trust accepted")
	}
	expired, err := h.signTrustToken(7, 2, 3, time.Now().Unix())
	if err != nil || h.verifyTrustToken(expired, 7, 2, 3) {
		t.Fatalf("expired trust: %v", err)
	}
}

func TestFactorChangesRetireDeviceTrust(t *testing.T) {
	h, db := registerTestHandlers(t, "trust.db")
	h.State = newLoginCSRFHandlers(t, "t").State
	uid, email, cleanup := insertEpochTestUser(t, db, "client")
	defer cleanup()
	admin := limitedAdminHandlers(db)
	client := &ClientHandlers{DB: h.DB, Logger: h.Logger}
	sess := &auth.Session{UserID: uid, Email: email}
	for i, change := range []http.HandlerFunc{
		admin.AdminSMSOTPConfirm, admin.AdminSMSOTPDisable, client.SMSOTPConfirm, client.SMSOTPDisable,
		admin.AdminEmailOTPConfirm, admin.AdminEmailOTPDisable, client.EmailOTPConfirm, client.EmailOTPDisable,
		admin.TwoFADisable, client.TwoFADisable,
	} {
		const code = "123456"
		exp := time.Now().UTC().Add(time.Hour)
		packageExec(t, db, `UPDATE users SET sms_otp_pending_hash = ?, sms_otp_pending_exp = ?,
			email_otp_pending_hash = ?, email_otp_pending_exp = ? WHERE id = ?`, auth.SMSOTPHash(code), exp, auth.EmailOTPHash(code), exp, uid)
		old, err := h.signTrustToken(uid, 0, int64(i), exp.Unix())
		if err != nil {
			t.Fatal(err)
		}
		r := loginMethodForm("/2fa", url.Values{"code": {code}})
		r = r.WithContext(middleware.ContextWithSession(r.Context(), sess))
		rec := httptest.NewRecorder()
		change(rec, r)
		c, err := loadSessionClaims(r.Context(), db, uid)
		if err != nil || c.Epoch != 0 || c.Generation != int64(i+1) || h.verifyTrustToken(old, uid, c.Epoch, c.Generation) {
			t.Fatalf("change %d: generation=%d epoch=%d err=%v redirect=%s", i, c.Generation, c.Epoch, err, rec.Header().Get("Location"))
		}
	}
	if err := writeTOTPSecret(t.Context(), db, h.State, uid, "test-secret"); err != nil {
		t.Fatal(err)
	}
	if c, err := loadSessionClaims(t.Context(), db, uid); err != nil || c.Generation != 11 {
		t.Fatalf("TOTP enrolment: generation=%d err=%v", c.Generation, err)
	}
}
