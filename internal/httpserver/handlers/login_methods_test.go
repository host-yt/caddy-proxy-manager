package handlers

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/portal"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func loginMethodExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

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
			ctx := context.Background()
			loginMethodExec(t, db, `INSERT INTO users (id, email, password_hash, role, has_passkey) VALUES
				(1, 'one@example.test', 'x', 'support', 1), (2, 'two@example.test', 'y', 'client', 1)`)
			for _, id := range []int64{1, 2} {
				loginMethodExec(t, db, "INSERT INTO webauthn_credentials (user_id, credential_id, public_key) VALUES (?, ?, ?)", id, []byte(itoa64(id)), []byte("key"))
				if err := SaveIdentity(ctx, db, id, "github", itoa64(id), "", "github"); err != nil {
					t.Fatal(err)
				}
			}
			check := func(id int64, want int) {
				t.Helper()
				var flag, keys, identities int
				err := db.QueryRow(`SELECT has_passkey,
					(SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = users.id),
					(SELECT COUNT(*) FROM oauth_identities WHERE user_id = users.id) FROM users WHERE id = ?`, id).
					Scan(&flag, &keys, &identities)
				if err != nil || flag != want || keys != want || identities != want {
					t.Fatalf("user %d: flag=%d keys=%d identities=%d err=%v", id, flag, keys, identities, err)
				}
			}
			binding, err := auth.SessionBinding(ctx, db, 1, 0, "one@example.test")
			if err != nil {
				t.Fatal(err)
			}
			sess := &auth.Session{UserID: 1, Epoch: 0, Binding: binding}
			const password = "updated test password"
			if path == "reset" {
				token, err := auth.CreateResetToken(ctx, db, 1, "")
				if err != nil {
					t.Fatal(err)
				}
				reset := func() int {
					rec := httptest.NewRecorder()
					h.ResetSubmit(rec, loginMethodForm("/auth/reset", url.Values{
						"token": {token}, "password": {password}, "password_confirm": {password},
					}))
					return rec.Code
				}
				loginMethodExec(t, db, "CREATE TRIGGER hold_identity BEFORE DELETE ON oauth_identities BEGIN SELECT RAISE(ABORT, 'busy'); END")
				if got := reset(); got != http.StatusInternalServerError {
					t.Fatalf("failed reset returned %d", got)
				}
				check(1, 1)
				loginMethodExec(t, db, "DROP TRIGGER hold_identity")
				if got := reset(); got != http.StatusSeeOther {
					t.Fatalf("retry returned %d", got)
				}
			} else {
				router := chi.NewRouter()
				router.Post("/users/{id}", limitedAdminHandlers(db).UsersUpdate)
				edit := func(pw string) {
					router.ServeHTTP(httptest.NewRecorder(), loginMethodForm("/users/1", url.Values{
						"email": {"one@example.test"}, "full_name": {"One"}, "role": {"support"}, "is_active": {"1"}, "password": {pw},
					}))
				}
				edit("")
				check(1, 1)
				edit(password)
			}
			cred := &webauthn.Credential{ID: []byte("late"), PublicKey: []byte("key")}
			if _, err := sess.SaveCredential(ctx, db, cred, "late"); !errors.Is(err, auth.ErrUserGone) {
				t.Fatalf("stale registration: %v", err)
			}
			check(1, 0)
			check(2, 1)
			if _, err := auth.FindUserByCredentialID(ctx, db, []byte("1")); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("removed passkey lookup: %v", err)
			}
			if _, err := h.saveProviderIdentity(ctx, 1, 0, providerIdentity{"github", "1", "", "github"}, false, nil); err == nil {
				t.Fatal("stale login accepted")
			}
		})
	}
}

func TestRecoveryKeepsSSOOnlySignIns(t *testing.T) {
	for _, path := range []string{"reset", "staff"} {
		t.Run(path, func(t *testing.T) {
			h, db := registerTestHandlers(t, "sso-only.db")
			db.SetMaxOpenConns(1)
			ctx := t.Context()
			const email = "one@example.test"
			const password = "updated test password"
			role := "client"
			if path == "staff" {
				role = "admin" // The edit also changes the role to support.
			}
			loginMethodExec(t, db, store.UpsertSettingSQL(), "oidc.password_login_disabled", "1", 0)
			loginMethodExec(t, db, `INSERT INTO users (id, email, password_hash, password_set, role, email_verified, has_passkey)
				VALUES (1, ?, 'old', 0, ?, 0, 1)`, email, role)
			loginMethodExec(t, db, "INSERT INTO webauthn_credentials (user_id, credential_id, public_key) VALUES (1, ?, ?)", []byte("id"), []byte("key"))
			ident := providerIdentity{"oidc", "subject", email, "issuer"}
			if err := SaveIdentity(ctx, db, 1, ident.provider, ident.subject, email, ident.issuer); err != nil {
				t.Fatal(err)
			}
			token, err := auth.CreateResetToken(ctx, db, 1, "")
			if err != nil {
				t.Fatal(err)
			}
			router := chi.NewRouter()
			router.Post("/users/{id}", limitedAdminHandlers(db).UsersUpdate)
			submit := func(newRole string) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				if path == "reset" {
					h.ResetSubmit(rec, loginMethodForm("/auth/reset", url.Values{
						"token": {token}, "password": {password}, "password_confirm": {password},
					}))
				} else {
					router.ServeHTTP(rec, loginMethodForm("/users/1", url.Values{
						"email": {email}, "full_name": {"One"}, "role": {newRole}, "is_active": {"1"}, "password": {password},
					}))
				}
				return rec
			}
			rec := submit("support")
			if path == "reset" {
				if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Password login is disabled") {
					t.Fatalf("expected SSO guidance, got status %d", rec.Code)
				}
			} else if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "err=Password+login+is+disabled") {
				t.Fatalf("expected staff warning, got %d %s", rec.Code, rec.Header().Get("Location"))
			}
			var intact int
			err = db.QueryRow(`SELECT COUNT(*) FROM users WHERE id = 1 AND role = ? AND password_hash = 'old'
				AND password_set = 0 AND email_verified = 0 AND auth_epoch = 0 AND has_passkey = 1
				AND EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = 1)
				AND EXISTS (SELECT 1 FROM password_resets WHERE user_id = 1 AND used_at IS NULL)`, role).Scan(&intact)
			if err != nil || intact != 1 {
				t.Fatalf("blocked replacement changed account or consumed link: %d %v", intact, err)
			}
			if _, err := h.saveProviderIdentity(ctx, 1, 0, ident, false, nil); err != nil {
				t.Fatalf("linked OIDC sign-in no longer works: %v", err)
			}
			// Retry the same token after enabling passwords, or keep the admin exemption.
			if path == "reset" {
				loginMethodExec(t, db, store.UpsertSettingSQL(), "oidc.password_login_disabled", "0", 0)
			}
			rec = submit("admin")
			if epoch, err := auth.UserEpoch(ctx, db, 1); err != nil || epoch != 1 || rec.Code != http.StatusSeeOther {
				t.Fatalf("allowed replacement: epoch=%d status=%d err=%v", epoch, rec.Code, err)
			}
		})
	}
}

func TestSSOOnlyAdminPasswordFallback(t *testing.T) {
	h, db := registerTestHandlers(t, "admin-fallback.db")
	h.State = newLoginCSRFHandlers(t, "a").State
	ctx := t.Context()
	const email = "admin@example.test"
	const password = "replacement password"
	loginMethodExec(t, db, store.UpsertSettingSQL(), "oidc.password_login_disabled", "1", 0)
	loginMethodExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (1, ?, 'old', 'admin')", email)
	if err := SaveIdentity(ctx, db, 1, "oidc", "subject", "different@example.test", "issuer"); err != nil {
		t.Fatal(err)
	}
	token, err := auth.CreateResetToken(ctx, db, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	reset := httptest.NewRecorder()
	h.ResetSubmit(reset, loginMethodForm("/auth/reset", url.Values{
		"token": {token}, "password": {password}, "password_confirm": {password},
	}))
	if reset.Code != http.StatusSeeOther || countRows(t, db, "SELECT COUNT(*) FROM oauth_identities") != 0 {
		t.Fatalf("admin recovery failed: status %d", reset.Code)
	}
	page := httptest.NewRecorder()
	h.LoginPage(page, httptest.NewRequest(http.MethodGet, reset.Header().Get("Location"), nil))
	csrf := loginCSRFCookieFrom(page)
	if page.Code != http.StatusOK || csrf == nil || !strings.Contains(page.Body.String(), "Admin password sign-in") ||
		!strings.Contains(page.Body.String(), `action="/auth/login"`) || !strings.Contains(page.Body.String(), `name="password"`) ||
		!strings.Contains(page.Body.String(), `name="csrf_token" value="`+csrf.Value+`"`) {
		t.Fatal("admin fallback form missing after reset")
	}
	t.Run("submit", func(t *testing.T) {
		h.RDB = portalTestRedis(t)
		h.Sessions = auth.NewSessionManager(h.RDB, "hpg_session", false, "lax", time.Hour)
		h.Sessions.SetEpochSource(db)
		r := loginMethodForm("/auth/login", url.Values{"email": {email}, "password": {password}, "csrf_token": {csrf.Value}})
		r.AddCookie(csrf)
		rec := httptest.NewRecorder()
		h.LoginSubmit(rec, r)
		cookie := cookieNamed(rec, "hpg_session")
		if rec.Header().Get("Location") != "/admin" || cookie == nil {
			t.Fatalf("admin password login failed: status %d", rec.Code)
		}
		r.AddCookie(cookie)
		if err := h.Sessions.Destroy(ctx, httptest.NewRecorder(), r); err != nil {
			t.Fatal(err)
		}
	})
}

func TestOIDCPortalPasswordSetup(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := newLoginCSRFHandlers(t, "p")
	h.DB = func() *sql.DB { return db }
	ctx := t.Context()
	const email = "a@b.c"
	const password = "new portal password"
	loginMethodExec(t, db, store.UpsertSettingSQL(), "oidc.enabled", "1", 0)
	loginMethodExec(t, db, store.UpsertSettingSQL(), "oidc.password_login_disabled", "1", 0)
	loginMethodExec(t, db, "UPDATE users SET password_set = 1, email_verified = 1 WHERE id = 1")
	ident := providerIdentity{"oidc", "subject", email, "issuer"}
	epoch, err := h.saveProviderIdentity(ctx, 1, 0, ident, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := auth.SessionBinding(ctx, db, 1, epoch, email)
	if err != nil {
		t.Fatal(err)
	}
	sess := &auth.Session{UserID: 1, Role: "client", Email: email, Epoch: epoch, Binding: binding, CSRFToken: "session"}
	ctx = middleware.ContextWithSession(ctx, sess)
	loginMethodExec(t, db, "INSERT INTO oauth_providers (provider, enabled, client_id) VALUES ('github', 1, 'test')")
	if canSetPortalPassword(ctx, db, sess) {
		t.Fatal("offered a password while the portal requires social login")
	}
	loginMethodExec(t, db, "UPDATE oauth_providers SET enabled = 0 WHERE provider = 'github'")
	templates, err := view.LoadAppTemplates()
	if err != nil {
		t.Fatal(err)
	}
	client := &ClientHandlers{DB: h.DB, Templates: templates, Logger: h.Logger}
	page := httptest.NewRecorder()
	client.AccountPage(page, httptest.NewRequestWithContext(ctx, http.MethodGet, "/app/account", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="/app/account/portal-password"`) {
		t.Fatalf("missing portal password setup: status %d", page.Code)
	}
	payload := map[string]string{}
	prepare := func(confirm string) bool {
		r := loginMethodForm("/app/account/portal-password", url.Values{"password": {password}, "password_confirm": {confirm}})
		return h.preparePortalPassword(ctx, httptest.NewRecorder(), r.WithContext(ctx), payload)
	}
	if prepare("different") || !prepare(password) {
		t.Fatal("unexpected password confirmation result")
	}
	hash, session := payload["portal_password_hash"], payload["link_session"]
	if hash == "" || hash == password || session != sess.CSRFToken || payload["link_user_id"] != "" {
		t.Fatal("invalid OIDC password setup state")
	}
	set := func(s *auth.Session, session, subject string) error {
		return h.setPortalPassword(ctx, s, session, ident.issuer, subject, hash)
	}
	stale := *sess
	stale.Epoch--
	impersonated := *sess
	impersonated.ImpersonatorUserID = 2
	if set(sess, "other", ident.subject) == nil || set(sess, session, "unknown") == nil ||
		set(&stale, session, ident.subject) == nil || set(&impersonated, session, ident.subject) == nil {
		t.Fatal("accepted invalid session or provider identity")
	}
	token, err := auth.CreateResetToken(ctx, db, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	loginMethodExec(t, db, "CREATE TRIGGER hold_reset BEFORE UPDATE ON password_resets BEGIN SELECT RAISE(ABORT, 'busy'); END")
	if set(sess, session, ident.subject) == nil || !canSetPortalPassword(ctx, db, sess) {
		t.Fatal("failed reset link invalidation did not roll back password setup")
	}
	loginMethodExec(t, db, "DROP TRIGGER hold_reset")
	if err := set(sess, session, ident.subject); err != nil {
		t.Fatal(err)
	}
	if set(sess, session, ident.subject) == nil || canSetPortalPassword(ctx, db, sess) {
		t.Fatal("setup can overwrite an existing password")
	}
	if _, err := auth.ConsumeResetToken(ctx, db, token); !errors.Is(err, auth.ErrResetTokenInvalid) {
		t.Fatalf("reset link after setup: %v", err)
	}
	if got := submitPanelPassword(h, email, password); got.Code != http.StatusForbidden || !strings.Contains(got.Body.String(), "Password login disabled") {
		t.Fatalf("expected SSO-only panel denial, got status %d", got.Code)
	}
	router := chi.NewRouter()
	unlink := &OAuthIdentityHandlers{DB: h.DB, Logger: h.Logger}
	router.Post("/{id}", unlink.Unlink)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/1", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("last SSO link removal: status %d", rec.Code)
	}
	if next, err := h.saveProviderIdentity(ctx, 1, epoch, ident, false, nil); err != nil || next != epoch {
		t.Fatalf("returning OIDC login: epoch=%d err=%v", next, err)
	}
	t.Run("portal login", func(t *testing.T) {
		rdb := portalTestRedis(t)
		p := &PortalHandlers{DB: h.DB, RDB: rdb, Auth: h, Portal: portal.New(h.DB), Logger: h.Logger}
		rec := httptest.NewRecorder()
		p.LoginSubmit(rec, portalPost(portalLoginPath, url.Values{"email": {email}, "password": {password}}))
		cookie := cookieNamed(rec, portalCookie)
		if rec.Code != http.StatusSeeOther || cookie == nil {
			t.Fatalf("portal login failed: status %d", rec.Code)
		}
		rdb.Del(ctx, portalSessPrefix+cookie.Value)
	})
}

func TestProvisionedOIDCPortalPassword(t *testing.T) {
	h, db := registerTestHandlers(t, "provisioned.db")
	ctx := t.Context()
	const email = "provisioned@example.test"
	loginMethodExec(t, db, store.UpsertSettingSQL(), "oidc.password_login_disabled", "1", 0)
	uid, err := provisionSSOUser(ctx, db, email, "client", "Client", true, "oidc", "subject", email, "issuer")
	if err != nil {
		t.Fatal(err)
	}
	binding, err := auth.SessionBinding(ctx, db, uid, 0, email)
	if err != nil {
		t.Fatal(err)
	}
	sess := &auth.Session{UserID: uid, Role: "client", Email: email, Binding: binding, CSRFToken: "original"}
	if !canSetPortalPassword(ctx, db, sess) {
		t.Fatal("auto-provisioned client cannot set a portal password")
	}
	// Returning clients have a nonempty throwaway hash from provisioning.
	ident := providerIdentity{"oidc", "subject", email, "issuer"}
	if _, err := h.saveProviderIdentity(ctx, uid, 0, ident, false, nil); err != nil {
		t.Fatal(err)
	}
	if !canSetPortalPassword(ctx, db, sess) {
		t.Fatal("returning passwordless OIDC client lost setup")
	}
	hash, err := auth.HashPassword(portalTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.setPortalPassword(ctx, sess, sess.CSRFToken, ident.issuer, ident.subject, hash); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := db.QueryRow("SELECT password_hash FROM users WHERE id = ? AND password_set = 1", uid).Scan(&stored); err != nil || stored != hash {
		t.Fatalf("provisioning hash was not replaced: %v", err)
	}
	if canSetPortalPassword(ctx, db, sess) || h.setPortalPassword(ctx, sess, sess.CSRFToken, ident.issuer, ident.subject, "replacement") == nil {
		t.Fatal("setup allowed a second password")
	}
}

func TestPortalPasswordStrictSessionContinuation(t *testing.T) {
	rdb := portalTestRedis(t)
	h, db := registerTestHandlers(t, "strict.db")
	h.RDB = rdb
	h.Sessions = auth.NewSessionManager(rdb, "hpg_session", true, "strict", time.Hour)
	h.Sessions.SetEpochSource(db)
	ctx := t.Context()
	const email = "strict@example.test"
	loginMethodExec(t, db, "INSERT INTO users (id, email, password_hash, password_set, role) VALUES (1, ?, '', 0, 'client')", email)
	if err := SaveIdentity(ctx, db, 1, "oidc", "subject", email, "issuer"); err != nil {
		t.Fatal(err)
	}
	login := func() (*auth.Session, *http.Cookie) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "https://panel.example.test/app/account", nil)
		rec := httptest.NewRecorder()
		sess, err := h.Sessions.Create(ctx, rec, r, auth.NewSession{UserID: 1, Email: email, Role: "client"})
		c := cookieNamed(rec, "hpg_session")
		if err != nil || c == nil || c.SameSite != http.SameSiteStrictMode {
			t.Fatalf("strict session creation: %v", err)
		}
		r.AddCookie(c)
		t.Cleanup(func() {
			if err := h.Sessions.Destroy(context.Background(), httptest.NewRecorder(), r); err != nil {
				t.Error(err)
			}
		})
		return sess, c
	}
	sess, original := login()
	_, other := login()
	hash, err := auth.HashPassword(portalTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	callback := func() *http.Cookie {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "https://panel.example.test/auth/oidc/callback", nil)
		rec := httptest.NewRecorder()
		h.portalPasswordCallback(ctx, rec, r, portalPasswordProof{Session: sess.CSRFToken, Issuer: "issuer", Subject: "subject", Hash: hash})
		c := cookieNamed(rec, portalPasswordCookie)
		if rec.Code != http.StatusOK || c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != portalPasswordPath {
			t.Fatalf("missing same-site continuation: %d", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `href="`+portalPasswordPath+`"`) || strings.Contains(body, hash) ||
			strings.Contains(body, sess.CSRFToken) || strings.Contains(body, c.Value) {
			t.Fatal("invalid continuation page")
		}
		return c
	}
	resume := func(ticket, session *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "https://panel.example.test"+portalPasswordPath, nil)
		r.AddCookie(ticket)
		if session != nil {
			r.AddCookie(session)
		}
		rec := httptest.NewRecorder()
		middleware.LoadSession(h.Sessions)(http.HandlerFunc(h.PortalPasswordContinue)).ServeHTTP(rec, r)
		return rec
	}
	for _, invalid := range []*http.Cookie{nil, other} {
		ticket := callback()
		if !strings.Contains(resume(ticket, invalid).Header().Get("Location"), "err=") ||
			resume(ticket, original).Code != http.StatusForbidden ||
			countRows(t, db, "SELECT COUNT(*) FROM users WHERE id = 1 AND password_hash = '' AND password_set = 0") != 1 {
			t.Fatal("missing or replaced session accepted, or ticket reusable")
		}
	}
	ticket := callback()
	if rec := resume(ticket, original); rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "flash=Access+portal+password+set") {
		t.Fatalf("original session rejected: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	var stored string
	if err := db.QueryRow("SELECT password_hash FROM users WHERE id = 1 AND password_set = 1").Scan(&stored); err != nil || stored != hash {
		t.Fatalf("password setup did not commit: %v", err)
	}
	if resume(ticket, original).Code != http.StatusForbidden {
		t.Fatal("replayed continuation accepted")
	}
}

func TestFirstProviderByEmailRetiresLocalCredentials(t *testing.T) {
	for _, provider := range []string{"oidc", "github", "google"} {
		t.Run(provider, func(t *testing.T) {
			db := mtlsTLSEditDB(t)
			h := newLoginCSRFHandlers(t, "s")
			h.DB = func() *sql.DB { return db }
			ctx := context.Background()
			hash, err := auth.HashPassword(portalTestPassword)
			if err != nil {
				t.Fatal(err)
			}
			loginMethodExec(t, db, "UPDATE users SET password_hash = ?, password_set = 1, email_verified = 1, has_passkey = 1 WHERE id = 1", hash)
			loginMethodExec(t, db, "INSERT INTO webauthn_credentials (user_id, credential_id, public_key) VALUES (1, ?, ?)", []byte("id"), []byte("key"))
			key, _, _, err := auth.CreateAPIKey(ctx, db, 1, "old", "client:read")
			if err != nil {
				t.Fatal(err)
			}
			const email = "a@b.c"
			binding, err := auth.SessionBinding(ctx, db, 1, 0, email)
			if err != nil {
				t.Fatal(err)
			}
			ident := providerIdentity{provider, "subject", email, provider}
			loginMethodExec(t, db, "CREATE TRIGGER hold_link BEFORE INSERT ON oauth_identities BEGIN SELECT RAISE(ABORT, 'busy'); END")
			if _, err := h.saveProviderIdentity(ctx, 1, 0, ident, true, nil); err == nil {
				t.Fatal("failed link accepted")
			}
			if ok, err := auth.SessionValid(ctx, db, 1, 0, binding); err != nil || !ok {
				t.Fatalf("session after rollback: %v %v", ok, err)
			}
			loginMethodExec(t, db, "DROP TRIGGER hold_link")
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
			if provider == "oidc" {
				t.Run("session", func(t *testing.T) {
					h.RDB = portalTestRedis(t)
					h.Sessions = auth.NewSessionManager(h.RDB, "hpg_session", false, "lax", time.Hour)
					h.Sessions.SetEpochSource(db)
					rec := httptest.NewRecorder()
					r := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback", nil)
					h.finalizeLoginAt(ctx, rec, r, 1, epoch, 0, provider, "sso")
					cookie := cookieNamed(rec, "hpg_session")
					if cookie == nil {
						t.Fatal("missing provider session")
					}
					r.AddCookie(cookie)
					sess, err := h.Sessions.Load(ctx, r)
					if err != nil || sess == nil || sess.UserID != 1 || sess.Epoch != epoch {
						t.Fatalf("provider session invalid: %v", err)
					}
				})
			}
		})
	}
}

// Intercept Redis before dialing so cleanup can stall without a live server.
type providerCleanupHook struct {
	calls   chan string
	started chan context.Context
	release chan struct{}
}

func (*providerCleanupHook) DialHook(next redis.DialHook) redis.DialHook { return next }

func (*providerCleanupHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (h *providerCleanupHook) ProcessHook(_ redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		h.calls <- cmd.Name()
		if cmd.Name() == "set" {
			h.started <- ctx
			<-h.release
		}
		return errors.New("redis unavailable")
	}
}

func TestFirstProviderDoesNotWaitForCleanupOrMail(t *testing.T) {
	db := mtlsTLSEditDB(t)
	loginMethodExec(t, db, "UPDATE users SET sms_otp_pending_hash = 'sms', email_otp_pending_hash = 'email' WHERE id = 1")
	h := newLoginCSRFHandlers(t, "s")
	h.DB = func() *sql.DB { return db }
	h.RDB = redis.NewClient(&redis.Options{})
	defer h.RDB.Close()
	h.Sessions = auth.NewSessionManager(h.RDB, "hpg_session", false, "lax", time.Hour)
	hook := &providerCleanupHook{make(chan string, 8), make(chan context.Context, 1), make(chan struct{})}
	h.RDB.AddHook(hook)
	log := &blockedResetLog{make(chan struct{}), make(chan struct{})}
	defer close(log.release)
	h.Mailer = &mail.Mailer{Logger: slog.New(slog.NewTextHandler(log, nil))}
	type requestKey struct{}
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), requestKey{}, "adopt"))
	defer cancel()
	done := make(chan error, 1)
	go func() {
		ident := providerIdentity{"github", "subject", "A@B.C", "github"}
		_, err := h.saveProviderIdentity(ctx, 1, 0, ident, true, nil)
		done <- err
	}()
	select {
	case err := <-done:
		cancel()
		close(hook.release)
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		close(hook.release)
		t.Fatal("provider login waited for Redis or mail")
	}
	select {
	case <-log.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("provider notice did not start")
	}
	select {
	case cleanup := <-hook.started:
		if cleanup.Value(requestKey{}) != "adopt" {
			t.Fatal("cleanup lost request context")
		}
		if deadline, ok := cleanup.Deadline(); !ok || time.Until(deadline) > 2*time.Second {
			t.Fatalf("unbounded cleanup: %v", deadline)
		}
		select {
		case <-cleanup.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("cleanup did not finish")
		}
		if len(hook.calls) != 2 || <-hook.calls != "set" || <-hook.calls != "del" {
			t.Fatal("expected only per-user OTP and cache invalidation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Redis cleanup did not start")
	}
	var cleared bool
	err := db.QueryRow("SELECT sms_otp_pending_hash IS NULL AND email_otp_pending_hash IS NULL FROM users WHERE id = 1").Scan(&cleared)
	if err != nil || !cleared {
		t.Fatalf("pending codes survived adoption: %v", err)
	}
}

func TestAddressEditRetiresLinks(t *testing.T) {
	for _, writer := range []string{"clients", "api", "staff"} {
		t.Run(writer, func(t *testing.T) {
			db := mtlsTLSEditDB(t)
			ctx := context.Background()
			admin := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: discardLoggerWP3()}
			api := &APIHandlers{DB: admin.DB, Logger: admin.Logger}
			router := chi.NewRouter()
			router.Post("/clients/{id}", admin.ClientsUpdate)
			router.Post("/staff/{id}", admin.UsersUpdate)
			router.Patch("/api/{id}", api.ClientUpdate)
			if writer == "staff" {
				loginMethodExec(t, db, "UPDATE users SET role = 'support' WHERE id = 1")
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
				router.ServeHTTP(httptest.NewRecorder(), r)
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
			loginMethodExec(t, db, "DELETE FROM password_resets")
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
		loginMethodExec(t, db, `UPDATE users SET sms_otp_pending_hash = ?, sms_otp_pending_exp = ?,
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
	if err := writeTOTPSecret(context.Background(), db, h.State, uid, "test-secret"); err != nil {
		t.Fatal(err)
	}
	if c, err := loadSessionClaims(context.Background(), db, uid); err != nil || c.Generation != 11 {
		t.Fatalf("TOTP enrolment: generation=%d err=%v", c.Generation, err)
	}
}

func TestTrustWithoutSessionStore(t *testing.T) {
	h, db := registerTestHandlers(t, "no-redis.db")
	h.State = newLoginCSRFHandlers(t, "t").State
	uid, email, cleanup := insertEpochTestUser(t, db, "client")
	defer cleanup()
	loginMethodExec(t, db, "UPDATE users SET email_otp_enabled = 1 WHERE id = ?", uid)
	h.Sessions = auth.NewSessionManager(nil, "hpg_session", false, "lax", time.Hour)
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	h.finalizeLoginAt(r.Context(), rec, r, uid, 0, 0, "password", "trusted")
	if rec.Code != http.StatusInternalServerError || cookieNamed(rec, "hpg_session") != nil {
		t.Fatalf("session store unavailable: got %d for %s", rec.Code, email)
	}
}

func TestTrustedLoginAfterFactorChange(t *testing.T) {
	rdb := portalTestRedis(t)
	h, db := registerTestHandlers(t, "login.db")
	h.State = newLoginCSRFHandlers(t, "t").State
	h.RDB = rdb
	h.Sessions = auth.NewSessionManager(rdb, "hpg_session", false, "lax", time.Hour)
	h.Sessions.SetEpochSource(db)
	uid, email, cleanup := insertEpochTestUser(t, db, "client")
	defer cleanup()
	hash, err := auth.HashPassword(portalTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	loginMethodExec(t, db, "UPDATE users SET password_hash = ?, email_otp_enabled = 1, trust_generation = 1 WHERE id = ?", hash, uid)
	for generation, want := range []string{"/auth/2fa", "/app"} {
		rec := httptest.NewRecorder()
		h.issueTrustCookie(rec, httptest.NewRequest(http.MethodGet, "/", nil), uid, 0, int64(generation))
		token := h.loginCSRFToken(rec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
		r := loginMethodForm("/auth/login", url.Values{"email": {email}, "password": {portalTestPassword}, "csrf_token": {token}})
		r.AddCookie(loginCSRFCookieFrom(rec))
		r.AddCookie(cookieNamed(rec, trustCookie))
		out := httptest.NewRecorder()
		h.LoginSubmit(out, r)
		if got := out.Header().Get("Location"); got != want {
			t.Fatalf("generation %d: got %d %q, want %q", generation, out.Code, got, want)
		}
	}
}

func TestLoginMethodConfirmation(t *testing.T) {
	h, db := registerTestHandlers(t, "confirmation.db")
	h.RDB = portalTestRedis(t)
	h.Sessions = auth.NewSessionManager(h.RDB, "hpg_session", false, "lax", time.Hour)
	uid, email, cleanup := insertEpochTestUser(t, db, "client")
	defer cleanup()
	hash, err := auth.HashPassword(portalTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	loginMethodExec(t, db, "UPDATE users SET password_hash = ?, password_set = 1 WHERE id = ?", hash, uid)
	sess := &auth.Session{UserID: uid, Email: email, Role: "client", CSRFToken: email}
	confirm := func(r *http.Request, provider string) bool {
		ctx := middleware.ContextWithSession(r.Context(), sess)
		payload := map[string]string{}
		if !h.providerStart(ctx, httptest.NewRecorder(), r.WithContext(ctx), provider, payload) {
			return false
		}
		return payload["link_user_id"] == itoa64(uid) && payload["link_session"] == sess.CSRFToken
	}
	for _, provider := range []string{"oidc", "github", "google"} {
		if confirm(httptest.NewRequest(http.MethodGet, "/auth/"+provider+"/start?link=1", nil), provider) ||
			confirm(loginMethodForm("/", url.Values{}), provider) {
			t.Fatalf("unconfirmed link for %s", provider)
		}
	}
	if !confirm(loginMethodForm("/", url.Values{"confirmation": {portalTestPassword}}), "oidc") {
		t.Fatal("confirmed link denied")
	}
	loginMethodExec(t, db, "UPDATE users SET password_set = 0 WHERE id = ?", uid)
	ctx := middleware.ContextWithSession(context.Background(), sess)
	if err := h.RDB.Set(ctx, "hpg:confirm:"+email+":passkey", auth.EmailOTPHash("test-code"), time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []bool{true, false} {
		r := loginMethodForm("/", url.Values{"confirmation": {"test-code"}})
		if got := h.confirmLoginMethod(ctx, httptest.NewRecorder(), r.WithContext(ctx), "passkey"); got != want {
			t.Fatalf("passkey confirmation=%v, want %v", got, want)
		}
	}
}
