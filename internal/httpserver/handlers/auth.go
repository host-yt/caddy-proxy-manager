package handlers

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"

	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	xnorm "golang.org/x/text/unicode/norm"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/captcha"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/oauth2x"
	"github.com/host-yt/caddy-proxy-manager/internal/obs"
	hpgoidc "github.com/host-yt/caddy-proxy-manager/internal/oidc"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/sms"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

// Brute-force lockout window. Per-(email,IP) bucket caps in this window;
// see locked/recordFail below for the rule.
const (
	loginFailWindow = 15 * time.Minute
	pending2FATTL   = 5 * time.Minute
	// trustDeviceTTL: how long a "remember this device" cookie skips 2FA
	// on the same browser. 30 days is a common balance.
	trustDeviceTTL = 30 * 24 * time.Hour
	trustCookie    = "hpg_2fa_trust"
)

// AuthHandlers groups password-login + reset + 2FA challenge handlers.
type AuthHandlers struct {
	DB        func() *sql.DB
	Sessions  *auth.Manager
	Templates *view.AuthTemplates
	Logger    *slog.Logger
	RDB       *redis.Client
	Mailer    *mail.Mailer
	Captcha   *captcha.Verifier
	OIDC      *hpgoidc.Service
	// OAuth2X drives the social-login providers (GitHub, Google) that run
	// alongside OIDC. nil disables their start/callback routes.
	OAuth2X *oauth2x.Service
	SMS     *sms.Sender
	// Passkeys is nil when WebAuthn is unavailable.
	Passkeys         *PasskeyHandlers
	AppURL           string
	Admin2FARequired func() (bool, error)
	// Metrics (nil-safe) - emits login/OTP/session counters.
	Metrics *obs.Metrics
	// State is the installstate manager used for AES-GCM encryption of
	// TOTP secrets at rest. When non-nil, login/verify paths prefer the
	// encrypted `users.totp_secret_enc` column; the legacy plaintext
	// `users.totp_secret` column is auto-migrated on first successful
	// verify.
	State *installstate.Manager
}

// readTOTPSecret returns the plaintext TOTP secret for a user, preferring
// the encrypted column. Returns ("", false) when no secret is provisioned.
func readTOTPSecret(ctx context.Context, db *sql.DB, st *installstate.Manager, userID int64) (string, bool, bool) {
	// last bool: needs migration (read from legacy column).
	var enc sql.NullString
	var plain sql.NullString
	if err := db.QueryRowContext(ctx,
		"SELECT totp_secret_enc, totp_secret FROM users WHERE id = ?", userID,
	).Scan(&enc, &plain); err != nil {
		return "", false, false
	}
	if enc.Valid && enc.String != "" && st != nil {
		pt, err := st.Decrypt(enc.String)
		if err == nil {
			return pt, true, false
		}
	}
	if plain.Valid && plain.String != "" {
		return plain.String, true, true
	}
	return "", false, false
}

// upgradeTOTPSecret re-encrypts a legacy plaintext TOTP secret into the new
// column and clears the old one. Idempotent. The write only lands while the
// row still holds the plaintext that was read: an enrollment or reset that
// committed in between must not be overwritten by the old authenticator.
func upgradeTOTPSecret(ctx context.Context, db *sql.DB, st *installstate.Manager, userID int64, plain string) {
	if st == nil {
		return
	}
	enc, err := st.Encrypt(plain)
	if err != nil {
		return
	}
	_, _ = db.ExecContext(ctx,
		"UPDATE users SET totp_secret_enc = ?, totp_secret = NULL WHERE id = ? AND totp_secret = ?", enc, userID, plain)
}

// Enrolment rotates device trust with the secret in the recovery code transaction.
func writeTOTPSecret(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, st *installstate.Manager, userID int64, plain string) error {
	if st == nil {
		// Fall back to plaintext column only when no manager is wired
		// (degraded mode; should never happen in production).
		_, err := db.ExecContext(ctx,
			"UPDATE users SET trust_generation = trust_generation + 1, totp_secret = ?, totp_secret_enc = NULL, totp_enabled = 1 WHERE id = ?",
			plain, userID)
		return err
	}
	enc, err := st.Encrypt(plain)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx,
		"UPDATE users SET trust_generation = trust_generation + 1, totp_secret_enc = ?, totp_secret = NULL, totp_enabled = 1 WHERE id = ?",
		enc, userID)
	return err
}

// clearTOTPSecret nulls both old + new columns.
func clearTOTPSecret(ctx context.Context, db *sql.DB, userID int64) error {
	_, err := db.ExecContext(ctx,
		"UPDATE users SET trust_generation = trust_generation + 1, totp_secret = NULL, totp_secret_enc = NULL, totp_enabled = 0 WHERE id = ?",
		userID)
	return err
}

// ---- Login -------------------------------------------------------------

type captchaViewData struct {
	CaptchaEnabled  bool
	CaptchaProvider string
	CaptchaSiteKey  string
}

func (h *AuthHandlers) captchaView() captchaViewData {
	if h == nil || h.Captcha == nil || !h.Captcha.Enabled() {
		return captchaViewData{}
	}
	return captchaViewData{CaptchaEnabled: true, CaptchaProvider: h.Captcha.Provider(), CaptchaSiteKey: h.Captcha.SiteKey()}
}

type loginViewData struct {
	captchaViewData
	Email                 string
	Error                 string
	Flash                 string
	LoginCSRF             string
	OIDCEnabled           bool
	OIDCProviderName      string
	GitHubEnabled         bool
	GoogleEnabled         bool
	PasswordLoginDisabled bool
	PasskeyRecovery       bool
	PasskeyEnabled        bool
	PasskeyRequest        *protocol.CredentialAssertion
	CSPNonce              string
	Lang                  string
	Brand                 Branding
}

// authBase / stamp* populate the CSP nonce + selected language onto each
// auth view payload. Auth templates render outside the admin/app layout
// so they need their own base bits per render.
func authBase(r *http.Request) (string, string) {
	return middleware.CSPNonce(r.Context()), i18n.LangFromRequest(r)
}

func (h *AuthHandlers) stampLogin(r *http.Request, d loginViewData) loginViewData {
	d.CSPNonce, d.Lang = authBase(r)
	if db := h.DB(); db != nil {
		d.Brand = LoadBranding(r.Context(), db)
	}
	return d
}
func (h *AuthHandlers) stampTOTP(r *http.Request, d totpViewData) totpViewData {
	d.CSPNonce, d.Lang = authBase(r)
	if db := h.DB(); db != nil {
		d.Brand = LoadBranding(r.Context(), db)
	}
	return d
}
func (h *AuthHandlers) stampForgot(r *http.Request, d forgotViewData) forgotViewData {
	d.VerifyMailbox = r.URL.Query().Get("verify") == "1"
	d.CSPNonce, d.Lang = authBase(r)
	if db := h.DB(); db != nil {
		d.Brand = LoadBranding(r.Context(), db)
	}
	return d
}
func (h *AuthHandlers) stampReset(r *http.Request, d resetViewData) resetViewData {
	d.CSPNonce, d.Lang = authBase(r)
	if db := h.DB(); db != nil {
		d.Brand = LoadBranding(r.Context(), db)
	}
	return d
}

// loginCSRFCookie double-submits a pre-session token on the login form so a
// cross-site form cannot sign the victim into an attacker's account.
const loginCSRFCookie = "hpg_login_csrf"

// loginCSRFToken reuses the visitor's login token (keeps other open tabs valid)
// or mints and sets a new one.
func (h *AuthHandlers) loginCSRFToken(w http.ResponseWriter, r *http.Request) string {
	key := h.loginCSRFKey()
	if c, err := r.Cookie(loginCSRFCookie); err == nil && validLoginCSRF(key, c.Value) {
		return c.Value
	}
	if key == nil {
		return ""
	}
	b := make([]byte, 32, 64)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(b)
	tok := base64.RawURLEncoding.EncodeToString(mac.Sum(b))
	http.SetCookie(w, &http.Cookie{
		Name: loginCSRFCookie, Value: tok, Path: "/auth/login", HttpOnly: true,
		Secure: h.Sessions != nil && h.Sessions.SecureForRequest(r), SameSite: http.SameSiteLaxMode,
	})
	return tok
}

// loginCSRFKey signs login tokens so a cookie tossed from a sibling subdomain
// cannot be forged; nil (no state manager) fails closed.
func (h *AuthHandlers) loginCSRFKey() []byte {
	if h.State == nil {
		return nil
	}
	k, err := h.State.DeriveKey("login-csrf")
	if err != nil {
		return nil
	}
	return k
}

// validLoginCSRF checks tok is random(32) || HMAC-SHA256(key, random).
func validLoginCSRF(key []byte, tok string) bool {
	b, err := base64.RawURLEncoding.DecodeString(tok)
	if key == nil || err != nil || len(b) != 64 {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(b[:32])
	return hmac.Equal(mac.Sum(nil), b[32:])
}

// verifyLoginCSRF fails closed unless the form token matches a server-signed login cookie.
func (h *AuthHandlers) verifyLoginCSRF(r *http.Request) bool {
	c, err := r.Cookie(loginCSRFCookie)
	if err != nil || !validLoginCSRF(h.loginCSRFKey(), c.Value) {
		return false
	}
	got := r.FormValue("csrf_token")
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(c.Value)) == 1
}

func (h *AuthHandlers) renderLogin(w http.ResponseWriter, r *http.Request, status int, data loginViewData) {
	data.Flash, data.Error = i18n.Message(data.Lang, data.Flash), i18n.Message(data.Lang, data.Error)
	data.LoginCSRF = h.loginCSRFToken(w, r)
	data.captchaViewData = h.captchaView()
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if h.OIDC != nil {
		if cfg, err := h.OIDC.CurrentConfigForUI(ctx); err == nil && cfg.Enabled && cfg.ClientID != "" && cfg.Issuer != "" {
			data.OIDCEnabled = true
			data.OIDCProviderName = cfg.ProviderName
			if data.OIDCProviderName == "" {
				data.OIDCProviderName = "SSO"
			}
		}
	}
	// Check SSO-only mode - load from DB directly (no cache needed here).
	if db := h.DB(); db != nil {
		var v string
		_ = db.QueryRowContext(ctx,
			"SELECT value FROM settings WHERE `key` = 'oidc.password_login_disabled' LIMIT 1",
		).Scan(&v)
		data.PasswordLoginDisabled = v == "1"
	}
	// Social-login button visibility - nil-safe, never errors.
	if h.OAuth2X != nil {
		data.GitHubEnabled = h.OAuth2X.Enabled(ctx, "github")
		data.GoogleEnabled = h.OAuth2X.Enabled(ctx, "google")
	}
	data.PasskeyEnabled = h.Passkeys != nil && h.Passkeys.WA != nil
	var buf bytes.Buffer
	if err := h.Templates.Render(&buf, "login.html.tmpl", data); err != nil {
		h.Logger.Error("render login", "err", err)
		http.Error(w, "render failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (h *AuthHandlers) LoginPage(w http.ResponseWriter, r *http.Request) {
	nonce, lang := authBase(r)
	h.renderLogin(w, r, http.StatusOK, h.stampLogin(r, loginViewData{Flash: r.URL.Query().Get("flash"), CSPNonce: nonce, Lang: lang}))
}

func parseLoginForm(w http.ResponseWriter, r *http.Request) bool {
	if !middleware.ParseAuthForm(w, r) {
		return false
	}
	if len(r.FormValue("email")) > 254 {
		http.Error(w, i18n.T(i18n.LangFromRequest(r), "login.long_email"), http.StatusBadRequest)
		return false
	}
	return true
}

func (h *AuthHandlers) captchaOK(ctx context.Context, r *http.Request) bool {
	if h.Captcha == nil {
		return true
	}
	token := firstNonEmpty(r.FormValue("cf-turnstile-response"), r.FormValue("h-captcha-response"), r.FormValue("g-recaptcha-response"))
	return h.Captcha.Verify(ctx, token, clientIPFromReq(r)) == nil
}

func (h *AuthHandlers) checkLoginPassword(ctx context.Context, r *http.Request, email, ip, hash, password string) (int, string) {
	if h.locked(ctx, email, ip) {
		return http.StatusTooManyRequests, "err.too_many"
	}
	if !h.captchaOK(ctx, r) {
		return http.StatusBadRequest, "err.captcha"
	}
	slow := (h.Captcha == nil || !h.Captcha.Enabled()) && h.emailFailCount(ctx, email) >= loginFailMaxEmail
	return h.verifyLoginPassword(ctx, auth.PanelPasswords, email, ip, hash, password, slow)
}

// Wait before VerifyPasswordBounded acquires a password-verification slot.
func (h *AuthHandlers) verifyLoginPassword(ctx context.Context, pool *auth.PasswordPool, email, ip, hash, password string, slow bool) (int, string) {
	if slow {
		select {
		case <-ctx.Done():
			return http.StatusServiceUnavailable, "err.unavailable"
		case <-time.After(loginFailDelay):
		}
	}
	err := pool.VerifyPasswordBounded(ctx, ip, hash, password)
	if errors.Is(err, auth.ErrPasswordThrottled) {
		return http.StatusTooManyRequests, "login.busy"
	}
	if err != nil {
		h.recordFail(ctx, email, ip)
		return http.StatusUnauthorized, "err.bad_login"
	}
	return 0, ""
}

func passwordLoginAllowed(ctx context.Context, db rowQuerier, role string) (bool, error) {
	// Both administrator roles need emergency access during an SSO outage.
	if role == "admin" || role == "super_admin" {
		return true, nil
	}
	const policySQL = "SELECT value FROM settings WHERE `key` = 'oidc.password_login_disabled' LIMIT 1"
	const lockedPolicySQL = policySQL + " FOR UPDATE"
	query := policySQL
	if _, inTx := db.(*sql.Tx); inTx && store.ForUpdate() != "" {
		// Keep the policy stable until recovery or invitation creation commits.
		query = lockedPolicySQL
	}
	var flag string
	err := db.QueryRowContext(ctx, query).Scan(&flag)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return flag != "1", err
}

func (h *AuthHandlers) LoginSubmit(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	if !parseLoginForm(w, r) {
		return
	}
	if !h.verifyLoginCSRF(r) {
		h.renderLogin(w, r, http.StatusForbidden, h.stampLogin(r, loginViewData{Error: i18n.T(lang, "login.expired")}))
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	password := r.FormValue("password")
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()

	if email == "" || password == "" {
		h.renderLogin(w, r, http.StatusBadRequest, h.stampLogin(r, loginViewData{Email: email, Error: i18n.T(lang, "login.required")}))
		return
	}

	ip := security.ClientIP(r)
	db := h.DB()
	if db == nil {
		h.renderLogin(w, r, http.StatusServiceUnavailable, h.stampLogin(r, loginViewData{Email: email, Error: i18n.T(lang, "err.db")}))
		return
	}

	identity := email
	var (
		userID          int64
		hash            string
		role            string
		isActive        bool
		totpEnabled     bool
		smsOTPEnabled   bool
		emailOTPEnabled bool
		// proofEpoch is the epoch this password proof is bound to: minting must
		// abort if a reset/demotion lands before the session or ticket exists.
		proofEpoch, generation int64
	)
	err := db.QueryRowContext(ctx,
		"SELECT id, email, password_hash, role, is_active, totp_enabled, sms_otp_enabled, email_otp_enabled, auth_epoch, trust_generation FROM users WHERE email = ? LIMIT 1",
		email,
	).Scan(&userID, &identity, &hash, &role, &isActive, &totpEnabled, &smsOTPEnabled, &emailOTPEnabled, &proofEpoch, &generation)
	unknown := errors.Is(err, sql.ErrNoRows)
	if err != nil && !unknown {
		h.Logger.Error("login query", "err", err)
		h.renderLogin(w, r, http.StatusInternalServerError, h.stampLogin(r, loginViewData{Email: email, Error: i18n.T(lang, "err.server")}))
		return
	}
	// An accent-insensitive database match must behave like a missing row.
	if strings.ToLower(identity) != email {
		unknown, identity, hash = true, email, ""
	}
	if status, msgKey := h.checkLoginPassword(ctx, r, identity, ip, hash, password); status != 0 {
		if status == http.StatusUnauthorized {
			uid, entity, reason := &userID, identity, "bad_password"
			if unknown {
				uid, entity, reason = nil, maskEmail(email), "unknown_email"
			}
			audit.Write(ctx, db, h.Logger, r, audit.Entry{
				UserID: uid, Action: "login.fail", Entity: "auth", EntityID: entity,
				Meta: map[string]any{"reason": reason},
			})
			h.Metrics.LoginEvent("fail", "password", "none")
		}
		h.renderLogin(w, r, status, h.stampLogin(r, loginViewData{Email: email, Error: i18n.T(lang, msgKey)}))
		return
	}
	email = identity

	if !isActive {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &userID, Action: "login.fail", Entity: "auth", EntityID: email,
			Meta: map[string]any{"reason": "disabled"},
		})
		h.Metrics.LoginEvent("fail", "password", "none")
		h.renderLogin(w, r, http.StatusForbidden, h.stampLogin(r, loginViewData{Email: email, Error: i18n.T(lang, "login.disabled")}))
		return
	}

	if allowed, err := passwordLoginAllowed(ctx, db, role); err != nil {
		h.renderLogin(w, r, http.StatusServiceUnavailable, h.stampLogin(r, loginViewData{Email: email, Error: i18n.T(lang, "err.unavailable")}))
		return
	} else if !allowed {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &userID, Action: "login.fail", Entity: "auth", EntityID: email,
			Meta: map[string]any{"reason": "password_login_disabled"},
		})
		h.renderLogin(w, r, http.StatusForbidden, h.stampLogin(r, loginViewData{
			Email: email, Error: i18n.T(lang, "login.sso"),
		}))
		return
	}

	h.clearFails(ctx, email, ip)

	var clientID int64
	if role == "client" {
		_ = db.QueryRowContext(ctx, "SELECT id FROM clients WHERE user_id = ?", userID).Scan(&clientID)
	}

	// "Remember this device" cookie skips 2FA for trustDeviceTTL.
	if (totpEnabled || smsOTPEnabled || emailOTPEnabled) && h.State != nil {
		if c, cerr := r.Cookie(trustCookie); cerr == nil && h.verifyTrustToken(c.Value, userID, proofEpoch, generation) {
			audit.Write(ctx, db, h.Logger, r, audit.Entry{
				UserID: &userID, Action: "2fa.skip.trusted_device", Entity: "auth", EntityID: email,
			})
			h.finalizeLoginAt(ctx, w, r, userID, proofEpoch, generation, "password", "trusted")
			return
		}
	}

	// Any 2FA enrolled → unified picker at /auth/2fa.
	if totpEnabled || smsOTPEnabled || emailOTPEnabled {
		h.startLogin2FA(ctx, w, r, userID, proofEpoch, clientID, email, role, "password")
		return
	}

	h.finalizeLoginAt(ctx, w, r, userID, proofEpoch, generation, "password", "none")
}

// sessionClaims is the authoritative identity for a session, read fresh from
// the users row. Never build it from a cached ticket or an existing session.
type sessionClaims struct {
	UserID     int64
	Email      string
	Role       string
	ClientID   int64
	ResellerID int64
	Restricted bool
	Epoch      int64
	Generation int64
}

// errUserInactive is a denied login for a row that exists but is disabled.
var errUserInactive = errors.New("auth: user is not active")

// loadSessionClaims reads every session claim from the users row. A missing
// row returns auth.ErrUserGone - callers must deny, never fall back to a
// permissive default.
func loadSessionClaims(ctx context.Context, db *sql.DB, userID int64) (sessionClaims, error) {
	if db == nil {
		return sessionClaims{}, errors.New("auth: no db")
	}
	var (
		c        sessionClaims
		rid      sql.NullInt64
		restrict int64
		active   bool
	)
	err := db.QueryRowContext(ctx,
		`SELECT email, role, is_active, reseller_id, COALESCE(is_restricted,0), auth_epoch, trust_generation
		   FROM users WHERE id = ?`, userID,
	).Scan(&c.Email, &c.Role, &active, &rid, &restrict, &c.Epoch, &c.Generation)
	if errors.Is(err, sql.ErrNoRows) {
		return sessionClaims{}, auth.ErrUserGone
	}
	if err != nil {
		return sessionClaims{}, err
	}
	if !active {
		return sessionClaims{}, errUserInactive
	}
	c.UserID = userID
	c.Restricted = restrict != 0
	if rid.Valid {
		c.ResellerID = rid.Int64
	}
	// An orphaned reseller (its row deleted, reseller_id nulled) must not read
	// as a full platform admin. Confine it whatever the mutation path did.
	if c.Role == "reseller" && c.ResellerID == 0 {
		c.Restricted = true
	}
	if c.Role == "client" {
		_ = db.QueryRowContext(ctx, "SELECT id FROM clients WHERE user_id = ?", userID).Scan(&c.ClientID)
	}
	return c, nil
}

// newSessionFor maps freshly-read claims onto the session mint input.
func newSessionFor(c sessionClaims) auth.NewSession {
	return auth.NewSession{
		UserID: c.UserID, Email: c.Email, Role: c.Role, ClientID: c.ClientID,
		ResellerID: c.ResellerID, Restricted: c.Restricted, Epoch: c.Epoch,
	}
}

// epochUnbound marks a caller that holds no epoch from its credential check.
const epochUnbound = int64(-1)

// finalizeLoginAt mints only if the authoritative epoch still equals the one
// observed when the credential was proven. Without this an old password proof
// could be restamped with the epoch of the reset that was meant to kill it.
func (h *AuthHandlers) finalizeLoginAt(ctx context.Context, w http.ResponseWriter, r *http.Request,
	userID, proofEpoch, generation int64, via, mfa string) {
	c, err := loadSessionClaims(ctx, h.DB(), userID)
	if err != nil {
		h.denyStaleLogin(w, r, err)
		return
	}
	if c.Epoch != proofEpoch || (via == "password" && c.Generation != generation) {
		h.denyStaleLogin(w, r, auth.ErrUserGone)
		return
	}
	if via == "password" && mfa == "none" && h.requirePasskey(ctx, w, r, c, via) {
		return
	}
	loginID, _ := ctx.Value(oidcLoginKey{}).(string)
	h.finalizeLoginClaims(ctx, w, r, c, via, mfa, loginID)
}

// denyStaleLogin ends a login whose user vanished, was disabled, or could not
// be re-read. Fail closed: no session is minted.
func (h *AuthHandlers) denyStaleLogin(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, auth.ErrUserGone), errors.Is(err, errUserInactive):
		http.Redirect(w, r, "/auth/login?flash=Account+is+no+longer+available.", http.StatusSeeOther)
	default:
		h.Logger.Error("login: claim reload", "err", err)
		h.renderLogin(w, r, http.StatusInternalServerError, h.stampLogin(r, loginViewData{Error: "Server error."}))
	}
}

func recordOIDCLogin(ctx context.Context, db *sql.DB, logger *slog.Logger, via, oidcLoginID string) {
	// Token exchange alone is insufficient. A denied or pending login must
	// never authorize disabling password sign-in.
	if via == "oidc" && oidcLoginID != "" {
		if _, err := db.ExecContext(ctx, store.UpsertSettingSQL(), oidcVerifiedLogin, oidcLoginID, 0); err != nil {
			logger.Warn("record successful OIDC login", "err", err)
		}
	}
}

func (h *AuthHandlers) finalizeLoginClaims(ctx context.Context, w http.ResponseWriter, r *http.Request,
	c sessionClaims, via, mfa, oidcLoginID string) {
	if _, err := h.Sessions.Create(ctx, w, r, newSessionFor(c)); err != nil {
		h.Logger.Error("session create", "err", err)
		h.renderLogin(w, r, http.StatusInternalServerError, h.stampLogin(r, loginViewData{Email: c.Email, Error: "Could not create session."}))
		return
	}
	db := h.DB()
	recordOIDCLogin(ctx, db, h.Logger, via, oidcLoginID)
	_, _ = db.ExecContext(ctx, "UPDATE users SET last_login_at = NOW() WHERE id = ?", c.UserID)
	action := "login.success"
	if via == "sso" {
		action = "sso_jump.success"
	}
	userID := c.UserID
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &userID, Action: action, Entity: "auth", EntityID: c.Email,
		Meta: map[string]any{"role": c.Role, "via": via, "mfa": mfa},
	})
	h.Metrics.LoginEvent("success", via, mfa)
	h.Metrics.SessionEvent("create")
	http.Redirect(w, r, loginHome(c.Role), http.StatusSeeOther)
}

func loginHome(role string) string {
	if home := middleware.RoleHome(role); home != "" {
		return home
	}
	return "/admin"
}

// Check the credentials themselves because older accounts can have a stale flag.
func hasLoginPasskey(ctx context.Context, db rowQuerier, uid int64) (bool, error) {
	var enrolled bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = ?)", uid).Scan(&enrolled)
	return enrolled, err
}

// Password and jump sign-ins reach this point only after ruling out OTP.
func (h *AuthHandlers) requirePasskey(ctx context.Context, w http.ResponseWriter, r *http.Request, proof sessionClaims, via string) bool {
	if !middleware.Admin2FARole(proof.Role) || h.Admin2FARequired == nil {
		return false
	}
	required, err := h.Admin2FARequired()
	if err != nil {
		http.Error(w, "2FA policy unavailable, retry shortly", http.StatusServiceUnavailable)
		return true
	}
	if !required {
		return false
	}
	db := h.DB()
	if db == nil {
		http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
		return true
	}
	enrolled, err := hasLoginPasskey(ctx, db, proof.UserID)
	if err != nil {
		http.Error(w, "2FA status unavailable, retry shortly", http.StatusServiceUnavailable)
		return true
	}
	if enrolled {
		h.promptPasskey(ctx, w, r, proof, via)
	}
	return enrolled
}

func (h *AuthHandlers) promptPasskey(ctx context.Context, w http.ResponseWriter, r *http.Request, proof sessionClaims, via string) {
	db := h.DB()
	if db == nil {
		http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
		return
	}
	allowed, err := passwordLoginAllowed(ctx, db, proof.Role)
	if err != nil {
		http.Error(w, "Sign-in policy unavailable, retry shortly", http.StatusServiceUnavailable)
		return
	}
	data := loginViewData{
		Error:           "Sign in with a passkey that verifies your PIN or biometrics. If unavailable, use a linked sign-in or contact your administrator.",
		PasskeyRecovery: allowed,
	}
	if h.Passkeys != nil && h.Passkeys.WA != nil {
		opts, err := h.Passkeys.beginAccountChallenge(ctx, db, w, proof, via)
		if err != nil {
			h.Logger.Error("start passkey challenge", "err", err, "user_id", proof.UserID)
		} else {
			data.Error = "Use your passkey or security key and verify with your PIN or biometrics to finish signing in."
			data.PasskeyRequest = opts
			w.Header().Set("Cache-Control", "no-store")
		}
	}
	h.renderLogin(w, r, http.StatusForbidden, h.stampLogin(r, data))
}

// Email matches and jump links must fail closed if enrollment cannot be read.
func loginOTPRequired(ctx context.Context, db rowQuerier, uid, epoch int64, email string) (bool, error) {
	var stored string
	var totp, sms, mail bool
	err := db.QueryRowContext(ctx, `SELECT email, totp_enabled, sms_otp_enabled, email_otp_enabled
		FROM users WHERE id = ? AND is_active = 1 AND auth_epoch = ?`, uid, epoch).Scan(&stored, &totp, &sms, &mail)
	if err != nil {
		return false, err
	}
	if !strings.EqualFold(stored, email) {
		return false, auth.ErrUserGone
	}
	return totp || sms || mail, nil
}

func (h *AuthHandlers) startLogin2FA(ctx context.Context, w http.ResponseWriter, r *http.Request,
	uid, epoch, clientID int64, email, role, via string) bool {
	ticket, err := h.issuePending2FAAt(ctx, uid, email, role, clientID, epoch, via)
	if err != nil {
		h.Logger.Error("pending 2fa issue", "err", err)
		http.Error(w, "Could not start 2FA challenge.", http.StatusServiceUnavailable)
		return false
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure follows the session manager's TLS and strict-mode policy.
		Name: "hpg_2fa_pending", Value: ticket, Path: "/", HttpOnly: true,
		Secure: h.Sessions.SecureForRequest(r), SameSite: http.SameSiteLaxMode,
		Expires: time.Now().Add(pending2FATTL),
	})
	http.Redirect(w, r, "/auth/2fa", http.StatusSeeOther)
	return true
}

// ---- 2FA challenge ------------------------------------------------------

type totpViewData struct {
	Error       string
	CSPNonce    string
	Lang        string
	Brand       Branding
	HasTOTP     bool
	HasSMS      bool
	HasEmail    bool
	HasRecovery bool
	// DefaultMethod: which tab is pre-selected. App → email → sms order,
	// falling through whichever the user has actually enrolled.
	DefaultMethod string
}

// twoFAMethodEnrolled reports whether method may complete a 2FA login for a
// user with the given enrolments. Recovery codes are checked when used, and an
// unknown method is left to the caller's own rejection.
func twoFAMethodEnrolled(method string, hasTOTP, hasSMS, hasEmail bool) bool {
	switch method {
	case "totp":
		return hasTOTP
	case "sms":
		return hasSMS
	case "email":
		return hasEmail
	default:
		return true
	}
}

// twoFAOptions reports which second-factor methods the given user has
// available + the default-pick following the app→email→sms preference.
func (h *AuthHandlers) twoFAOptions(ctx context.Context, userID int64) (hasTOTP, hasSMS, hasEmail, hasRecovery bool, defaultMethod string) {
	db := h.DB()
	if db == nil {
		return
	}
	_ = db.QueryRowContext(ctx,
		"SELECT totp_enabled, sms_otp_enabled, email_otp_enabled FROM users WHERE id = ?",
		userID,
	).Scan(&hasTOTP, &hasSMS, &hasEmail)
	var n int
	_ = db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
		userID,
	).Scan(&n)
	hasRecovery = n > 0
	switch {
	case hasTOTP:
		defaultMethod = "totp"
	case hasEmail:
		defaultMethod = "email"
	case hasSMS:
		defaultMethod = "sms"
	case hasRecovery:
		defaultMethod = "recovery"
	}
	return
}

// renderTOTP is callable with an old (w, status, data) signature; the
// older call sites are kept literal but the helper now stamps CSPNonce +
// Lang from the http.Request via the wrapping httpReq() context the
// middleware put on the chain. When the request isn't available we leave
// the fields empty (will be blocked by CSP - that's the contract).
func (h *AuthHandlers) renderTOTP(w http.ResponseWriter, status int, d totpViewData) {
	d.Error = i18n.Message(d.Lang, d.Error)
	var buf bytes.Buffer
	if err := h.Templates.Render(&buf, "totp_challenge.html.tmpl", d); err != nil {
		h.Logger.Error("render totp", "err", err)
		http.Error(w, "render failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (h *AuthHandlers) TOTPChallenge(w http.ResponseWriter, r *http.Request) {
	pend, ok := h.readPending2FA(r)
	if !ok {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	d := totpViewData{}
	d.HasTOTP, d.HasSMS, d.HasEmail, d.HasRecovery, d.DefaultMethod = h.twoFAOptions(ctx, pend.UserID)
	h.renderTOTP(w, http.StatusOK, h.stampTOTP(r, d))
}

// renderTOTPRetry re-renders the picker with an error, preserving the
// user's enrolled-method list so they can pick another factor.
func (h *AuthHandlers) renderTOTPRetry(w http.ResponseWriter, r *http.Request, status int, msg string) {
	pend, ok := h.readPending2FA(r)
	if !ok {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	d := totpViewData{Error: msg}
	d.HasTOTP, d.HasSMS, d.HasEmail, d.HasRecovery, d.DefaultMethod = h.twoFAOptions(r.Context(), pend.UserID)
	h.renderTOTP(w, status, h.stampTOTP(r, d))
}

// TOTPVerify validates whichever second-factor the user picked on the
// /auth/2fa page (totp | recovery | sms | email). totp also accepts a
// recovery code in the same field as a graceful-degradation path.
func (h *AuthHandlers) TOTPVerify(w http.ResponseWriter, r *http.Request) {
	if !middleware.ParseAuthForm(w, r) {
		return
	}
	method := strings.TrimSpace(r.FormValue("method"))
	code := strings.TrimSpace(r.FormValue("code"))
	trustDev := r.FormValue("trust_device") == "on"

	pend, ok := h.readPending2FA(r)
	if !ok {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	db := h.DB()
	ticket := pending2FATicket(r)

	success := false
	hasTOTP, hasSMS, hasEmail, hasRecovery, defaultMethod := h.twoFAOptions(ctx, pend.UserID)
	if method == "" {
		method = defaultMethod
		if method == "" {
			method = "totp"
		}
	}
	mfaTag := method
	// Only a factor the user enrolled may complete the login. Without this an
	// email or SMS code stood in for an authenticator the user relies on, so a
	// mailbox alone was enough to pass 2FA.
	if !twoFAMethodEnrolled(method, hasTOTP, hasSMS, hasEmail) || (method == "recovery" && !hasRecovery) {
		h.renderTOTPRetry(w, r, http.StatusBadRequest, "That method is not enabled for this account.")
		return
	}

	if code == "" {
		h.renderTOTPRetry(w, r, http.StatusBadRequest, "Enter a code.")
		return
	}
	var secret, otpTicket, refundID string
	var needsMigrate bool
	switch method {
	case "totp":
		secret, ok, needsMigrate = readTOTPSecret(ctx, db, h.State, pend.UserID)
		if !ok {
			h.renderTOTPRetry(w, r, http.StatusInternalServerError, "Server error.")
			return
		}
		fallthrough
	case "recovery":
		refundID = rand.Text()
	case "sms", "email":
		c, err := r.Cookie("hpg_" + method + "otp")
		if err != nil || c.Value == "" {
			h.renderTOTPRetry(w, r, http.StatusBadRequest, "Send a code first.")
			return
		}
		otpTicket = c.Value
	default:
		h.renderTOTPRetry(w, r, http.StatusBadRequest, "Unknown method.")
		return
	}

	allowed, last := h.reserve2FA(ctx, pend.UserID, ticket, refundID)
	if !allowed {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &pend.UserID, Action: "2fa.locked", Entity: "auth", EntityID: pend.Email,
		})
		h.consumePending2FA(r)
		http.Redirect(w, r, "/auth/login?flash=Too+many+failed+codes", http.StatusSeeOther)
		return
	}

	switch method {
	case "totp":
		if ctr, err := auth.MatchTOTP(secret, code, time.Now()); err == nil && h.markTOTPConsumed(ctx, pend.UserID, ctr) {
			success = true
			if needsMigrate {
				upgradeTOTPSecret(ctx, db, h.State, pend.UserID, secret)
			}
			break
		}
		fallthrough
	case "recovery":
		err := tryRecoveryCode(ctx, auth.PanelPasswords, security.ClientIP(r), db, pend.UserID, code)
		if errors.Is(err, auth.ErrPasswordThrottled) {
			h.refund2FA(pend.UserID, ticket, refundID)
			// A timed-out request cannot reload the pending ticket.
			h.renderTOTP(w, http.StatusTooManyRequests, h.stampTOTP(r, totpViewData{
				Error: "Verification is busy. Please try again.", DefaultMethod: method,
				HasTOTP: hasTOTP, HasSMS: hasSMS, HasEmail: hasEmail, HasRecovery: hasRecovery,
			}))
			return
		}
		if err == nil {
			success = true
			mfaTag = "recovery"
		}
	case "sms":
		cleaned := strings.ReplaceAll(code, "-", "")
		if uid, verr := auth.VerifySMSOTP(ctx, h.RDB, otpTicket, cleaned); verr == nil && uid == pend.UserID {
			success = true
			h.Sessions.ClearCookie(w, r, "hpg_smsotp")
		}
	case "email":
		if uid, verr := auth.VerifyEmailOTP(ctx, h.RDB, otpTicket, code); verr == nil && uid == pend.UserID {
			success = true
			h.Sessions.ClearCookie(w, r, "hpg_emailotp")
		}
	}

	if !success {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &pend.UserID, Action: "2fa.fail", Entity: "auth", EntityID: pend.Email,
			Meta: map[string]any{"method": mfaTag},
		})
		h.Metrics.OTPAttempt(mfaTag, "fail")
		if last {
			h.consumePending2FA(r)
			h.Sessions.ClearCookie(w, r, "hpg_smsotp")
			h.Sessions.ClearCookie(w, r, "hpg_emailotp")
			http.Redirect(w, r, "/auth/login?flash=Too+many+failed+codes", http.StatusSeeOther)
			return
		}
		h.renderTOTPRetry(w, r, http.StatusUnauthorized, "Invalid code.")
		return
	}

	if !h.consumePending2FA(r) {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	h.clearAttempts(ctx, ticket)
	h.clear2FAFails(ctx, pend.UserID)
	claims, ok := h.claimsForPending(ctx, w, r, pend)
	if !ok {
		return
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &pend.UserID, Action: "2fa.success", Entity: "auth", EntityID: pend.Email,
		Meta: map[string]any{"method": mfaTag},
	})
	h.Metrics.OTPAttempt(mfaTag, "success")
	if trustDev {
		h.issueTrustCookie(w, r, pend.UserID, pend.Epoch, pend.Generation)
	}
	h.finalizeLoginClaims(ctx, w, r, claims, pendViaOrPassword(pend), mfaTag, pend.OIDCLoginID)
}

// TwoFASend dispatches an OTP code for the picker page. POST form field
// `method`=sms|email. Returns 204 on success, 4xx/5xx with text body on
// failure. Requires pending 2FA cookie (no session yet).
func (h *AuthHandlers) TwoFASend(w http.ResponseWriter, r *http.Request) {
	if !middleware.ParseAuthForm(w, r) {
		return
	}
	method := strings.TrimSpace(r.FormValue("method"))
	pend, ok := h.readPending2FA(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	otpTicket, err := h.sendLoginOTP(ctx, r, pend.UserID, method)
	if err != nil {
		var se *otpSendError
		if !errors.As(err, &se) {
			se = &otpSendError{status: http.StatusInternalServerError, msg: "server error"}
		}
		if se.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(se.retryAfter))
		}
		http.Error(w, se.msg, se.status)
		return
	}
	name, ttl := "hpg_smsotp", time.Duration(auth.SMSOTPTTLSeconds)*time.Second
	if method == "email" {
		name, ttl = "hpg_emailotp", time.Duration(auth.EmailOTPTTLSeconds)*time.Second
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: otpTicket, Path: "/", HttpOnly: true,
		Secure: h.Sessions.SecureForRequest(r), SameSite: http.SameSiteLaxMode,
		Expires: time.Now().Add(ttl),
	})
	w.Header().Set("X-Resend-After", strconv.Itoa(int(otpResendCooldown.Seconds())))
	w.WriteHeader(http.StatusNoContent)
}

// otpSendError is a login-OTP send failure with the status and text to show.
type otpSendError struct {
	status     int
	msg        string
	retryAfter int
}

func (e *otpSendError) Error() string { return e.msg }

// sendLoginOTP delivers a login code over an ENROLLED sms|email factor and
// returns the verification ticket. Shared by the panel and the portal so both
// apply the same enrolment check, cooldown and daily cap. The email code goes
// to the address on the account row now, never one cached in the challenge:
// an address replaced mid-login must stop receiving codes.
func (h *AuthHandlers) sendLoginOTP(ctx context.Context, r *http.Request, userID int64, method string) (string, error) {
	db := h.DB()
	if db == nil || h.RDB == nil {
		return "", &otpSendError{status: http.StatusServiceUnavailable, msg: "service unavailable"}
	}
	_, hasSMS, hasEmail, _, _ := h.twoFAOptions(ctx, userID)
	if (method == "sms" && !hasSMS) || (method == "email" && !hasEmail) {
		return "", &otpSendError{status: http.StatusBadRequest, msg: "method not enabled for this account"}
	}
	serverErr := &otpSendError{status: http.StatusInternalServerError, msg: "server error"}

	switch method {
	case "sms":
		var phone sql.NullString
		_ = db.QueryRowContext(ctx, "SELECT phone_e164 FROM users WHERE id = ?", userID).Scan(&phone)
		if !phone.Valid || phone.String == "" {
			return "", &otpSendError{status: http.StatusBadRequest, msg: "no phone on file"}
		}
		if h.SMS == nil {
			return "", &otpSendError{status: http.StatusServiceUnavailable, msg: "sms not configured"}
		}
		sentN, err := reserveSMS(ctx, h.RDB, userID, phone.String, false)
		if err != nil {
			return "", err
		}
		code, err := auth.GenerateSMSOTP()
		if err != nil {
			return "", serverErr
		}
		otpTicket, err := auth.StoreSMSOTP(ctx, h.RDB, userID, code)
		if err != nil {
			return "", serverErr
		}
		body := fmt.Sprintf("Code #%d: %s", sentN, formatSMSCode(code))
		if err := h.SMS.Send(ctx, phone.String, body); err != nil {
			h.Logger.Warn("sms send", "err", err)
			return "", &otpSendError{status: http.StatusBadGateway, msg: "sms provider error"}
		}
		return otpTicket, nil

	case "email":
		if h.Mailer == nil {
			return "", &otpSendError{status: http.StatusServiceUnavailable, msg: "mailer not configured"}
		}
		if active, retry, _ := checkResendCooldown(ctx, h.RDB, userID, "email"); active {
			return "", &otpSendError{status: http.StatusTooManyRequests, msg: fmt.Sprintf("wait %ds before resending", retry), retryAfter: retry}
		}
		if n, _ := countDailySends(ctx, h.RDB, userID, "email", time.Now().UTC().Format("20060102")); n > otpDailyCap {
			return "", &otpSendError{status: http.StatusTooManyRequests, msg: fmt.Sprintf("daily email limit (%d) reached", otpDailyCap)}
		}
		var email string
		var fullName sql.NullString
		if err := db.QueryRowContext(ctx, "SELECT email, full_name FROM users WHERE id = ?", userID).Scan(&email, &fullName); err != nil || email == "" {
			return "", serverErr
		}
		code, err := auth.GenerateEmailOTP()
		if err != nil {
			return "", serverErr
		}
		otpTicket, err := auth.StoreEmailOTP(ctx, h.RDB, userID, code)
		if err != nil {
			return "", serverErr
		}
		if err := sendOTPEmail(ctx, h.Mailer, db, r, email, fullName.String, code,
			"otp.login_title",
			"otp.login_intro",
			int(auth.EmailOTPTTLSeconds/60)); err != nil {
			h.Logger.Warn("email send", "err", err)
			return "", &otpSendError{status: http.StatusBadGateway, msg: "smtp send failed"}
		}
		return otpTicket, nil
	}
	return "", &otpSendError{status: http.StatusBadRequest, msg: "unknown method"}
}

// pendViaOrPassword returns the recorded via, defaulting to "password" for
// records created before the field was added.
func pendViaOrPassword(p pending2FA) string {
	if p.Via == "" {
		return "password"
	}
	return p.Via
}

// Panel tickets share one budget across all verification methods.
const otpMaxAttempts = 5

// otpResendCooldown enforces a server-side delay between resends so a
// stolen pending2FA cookie can't burn the daily SMS budget instantly.
const otpResendCooldown = 60 * time.Second

// otpDailyCap stops the same user from flooding their own phone/inbox
// (or our SMS bill) across multiple sessions in 24h.
const otpDailyCap = 10

func checkResendCooldown(ctx context.Context, rdb *redis.Client, userID int64, method string) (bool, int, error) {
	if rdb == nil {
		return false, 0, errors.New("OTP store unavailable")
	}
	key := fmt.Sprintf("hpg:2fa:cooldown:%d:%s", userID, method)
	ok, err := rdb.SetNX(ctx, key, "1", otpResendCooldown).Result()
	if err != nil || ok {
		return false, 0, err
	}
	ttl, _ := rdb.TTL(ctx, key).Result()
	if ttl <= 0 {
		ttl = otpResendCooldown
	}
	return true, int(ttl.Seconds()), nil
}

func countDailySends(ctx context.Context, rdb *redis.Client, userID int64, method, day string) (int64, error) {
	if rdb == nil {
		return 0, errors.New("OTP store unavailable")
	}
	key := fmt.Sprintf("hpg:2fa:sent:%d:%s:%s", userID, method, day)
	return middleware.IncrWithTTL(ctx, rdb, key, 26*time.Hour)
}

// Login keeps best-effort delivery limits. Enrolment requires all reservations.
func reserveSMS(ctx context.Context, rdb *redis.Client, userID int64, phone string, enrolment bool) (int64, error) {
	unavailable := &otpSendError{status: http.StatusServiceUnavailable, msg: "SMS unavailable. Please try again later."}
	active, retry, err := checkResendCooldown(ctx, rdb, userID, "sms")
	if rdb == nil || (err != nil && enrolment) {
		return 0, unavailable
	}
	if active {
		return 0, &otpSendError{status: http.StatusTooManyRequests, msg: fmt.Sprintf("wait %ds before resending", retry), retryAfter: retry}
	}
	day := time.Now().UTC().Format("20060102")
	n, err := countDailySends(ctx, rdb, userID, "sms", day)
	if err != nil && enrolment {
		return 0, unavailable
	}
	limit := &otpSendError{status: http.StatusTooManyRequests, msg: fmt.Sprintf("daily SMS limit (%d) reached", otpDailyCap)}
	if n > otpDailyCap {
		return 0, limit
	}
	if !enrolment {
		return n, nil
	}
	key := fmt.Sprintf("hpg:2fa:enrol:phone:%x:%s", sha256.Sum256([]byte(strings.TrimSpace(phone))), day)
	sent, err := middleware.IncrWithTTL(ctx, rdb, key, 26*time.Hour)
	if err != nil {
		return 0, unavailable
	}
	if sent > otpDailyCap {
		return 0, limit
	}
	return n, nil
}

// formatSMSCode renders a 6-digit OTP as "123-456" for SMS body
// readability. The hyphen is cosmetic; verify path strips it.
func formatSMSCode(code string) string {
	if len(code) != 6 {
		return code
	}
	return code[:3] + "-" + code[3:]
}

// Reserve both limits in one step. A consumed panel ticket cannot start
// another check after success clears its counters. Portal uses GETDEL instead.
var reserve2FAScript = redis.NewScript(`
local function count(key, ttl)
	local value = redis.call('GET', key)
	if not value then return 0 end
	if redis.call('TTL', key) == -1 then redis.call('EXPIRE', key, ttl) end
	local n = tonumber(value)
	if not n or n < 0 then error('invalid attempt counter') end
	return n
end
if KEYS[2] and redis.call('EXISTS', KEYS[3]) == 0 then return 0 end
local user = count(KEYS[1], ARGV[1])
local ticket = KEYS[2] and count(KEYS[2], ARGV[2]) or 0
local userMax, ticketMax = tonumber(ARGV[3]), tonumber(ARGV[4])
if user >= userMax or ticket >= ticketMax then return 0 end
local function reserve(key, ttl)
	if redis.call('INCR', key) == 1 then
		redis.call('EXPIRE', key, ttl)
		redis.call('DEL', key .. ':holds')
	end
	if ARGV[5] ~= '' then
		redis.call('SADD', key .. ':holds', ARGV[5])
		redis.call('PEXPIRE', key .. ':holds', redis.call('PTTL', key))
	end
end
reserve(KEYS[1], ARGV[1])
if KEYS[2] then reserve(KEYS[2], ARGV[2]) end
if user + 1 == userMax or ticket + 1 == ticketMax then return 2 end
return 1
`)

func (h *AuthHandlers) reserve2FA(ctx context.Context, userID int64, ticket, refundID string) (allowed, last bool) {
	if h.RDB == nil {
		return false, false
	}
	keys := []string{h.twoFAFailKey(userID)}
	if ticket != "" {
		keys = append(keys, "hpg:otp:attempts:"+ticket, pending2FAKeyPrefix+ticket)
	}
	n, err := reserve2FAScript.Run(ctx, h.RDB, keys,
		int(loginFailWindow/time.Second), int(pending2FATTL/time.Second), twoFAFailLimit, otpMaxAttempts, refundID).Int()
	return err == nil && (n == 1 || n == 2), n == 2
}

// A refund belongs to one reservation. Never decrement a replacement
// counter after success or expiry, even if Redis retries the script.
var refund2FAScript = redis.NewScript(`
for _, key in ipairs(KEYS) do
	if redis.call('SREM', key .. ':holds', ARGV[1]) == 1 then
		local n = tonumber(redis.call('GET', key) or '0')
		if n == 1 then redis.call('DEL', key)
		elseif n > 1 then redis.call('DECR', key) end
	end
end
return 1
`)

func (h *AuthHandlers) refund2FA(userID int64, ticket, refundID string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	keys := []string{h.twoFAFailKey(userID)}
	if ticket != "" {
		keys = append(keys, "hpg:otp:attempts:"+ticket)
	}
	if err := refund2FAScript.Run(ctx, h.RDB, keys, refundID).Err(); err != nil && h.Logger != nil {
		h.Logger.Warn("refund 2FA attempt", "err", err)
	}
}

// clearAttempts drops the per-ticket attempt counter on success.
func (h *AuthHandlers) clearAttempts(ctx context.Context, key string) {
	if h.RDB == nil {
		return
	}
	key = "hpg:otp:attempts:" + key
	_ = h.RDB.Del(ctx, key, key+":holds").Err()
}

// pending2FATicket pulls the raw cookie value used as the attempt key.
// Falls back to a synthetic value if absent.
func pending2FATicket(r *http.Request) string {
	if c, err := r.Cookie("hpg_2fa_pending"); err == nil {
		return c.Value
	}
	return "anon"
}

var recoveryCodePattern = regexp.MustCompile(`^[a-z2-7]{4}(-[a-z2-7]{4}){3}$`)

func tryRecoveryCode(ctx context.Context, pool *auth.PasswordPool, ip string, db *sql.DB, userID int64, code string) error {
	code = strings.TrimSpace(code)
	if ctx.Err() != nil {
		return auth.ErrPasswordThrottled
	}
	if !recoveryCodePattern.MatchString(code) {
		return auth.ErrPasswordMismatch
	}
	rows, err := db.QueryContext(ctx,
		"SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", userID)
	if err != nil {
		return auth.ErrPasswordThrottled
	}
	// Release the DB connection before waiting for a slot or running Argon2.
	type rc struct {
		id   int64
		hash string
	}
	codes := make([]rc, 0, 8) // Enrollment issues eight recovery codes.
	for rows.Next() {
		var c rc
		if err = rows.Scan(&c.id, &c.hash); err != nil {
			break
		}
		codes = append(codes, c)
	}
	if closeErr := rows.Close(); err != nil || closeErr != nil || rows.Err() != nil { //nolint:sqlclosecheck // must be closed before the slow KDF loop
		return auth.ErrPasswordThrottled
	}

	return pool.WithSlot(ctx, ip, func() error {
		for _, c := range codes {
			if ctx.Err() != nil {
				return auth.ErrPasswordThrottled
			}
			err := auth.VerifyPassword(c.hash, code)
			// Argon2 cannot be cancelled, including on the last hash.
			if ctx.Err() != nil {
				return auth.ErrPasswordThrottled
			}
			if err != nil {
				continue
			}
			// Conditional claim: only one concurrent redeemer gets the row.
			res, err := db.ExecContext(ctx, "UPDATE recovery_codes SET used_at = NOW() WHERE id = ? AND used_at IS NULL", c.id)
			if err != nil {
				return auth.ErrPasswordThrottled
			}
			n, err := res.RowsAffected()
			if err != nil {
				return auth.ErrPasswordThrottled
			}
			if n == 1 {
				return nil
			}
			return auth.ErrPasswordMismatch
		}
		return auth.ErrPasswordMismatch
	})
}

// ---- Logout -------------------------------------------------------------

func (h *AuthHandlers) Logout(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := h.DB()
	sess := middleware.SessionFromContext(ctx)
	if sess == nil {
		sess, _ = h.Sessions.Load(ctx, r)
	}
	if sess != nil && db != nil {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &sess.UserID, Action: "logout", Entity: "auth", EntityID: sess.Email,
		})
	}
	if err := h.Sessions.Logout(ctx, w, r, sess); err != nil {
		h.Logger.Error("logout: session revocation failed", "err", err)
	}
	http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
}

// EndImpersonation drops the impersonation session and re-issues a
// normal admin session for ImpersonatorUserID. Safe to call when no
// impersonation is active - just redirects back to /admin.
func (h *AuthHandlers) EndImpersonation(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sess, _ := h.Sessions.Load(ctx, r)
	if sess == nil || !sess.IsImpersonating() {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	// Re-read the admin: a demotion or deletion during impersonation must not
	// be restored from the session's cached identity.
	// The restored session must carry the epoch that authorized it: a
	// revocation landing between Load and this reload must not be laundered
	// into a fresh session stamped with the new epoch.
	admin, err := loadSessionClaims(ctx, db, sess.ImpersonatorUserID)
	if err == nil && admin.Epoch != sess.ImpersonatorEpoch {
		err = auth.ErrUserGone
	}
	if err != nil {
		h.Sessions.Destroy(ctx, w, r)
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	admin.ClientID = 0
	h.Sessions.Destroy(ctx, w, r)
	if _, err := h.Sessions.Create(ctx, w, r, newSessionFor(admin)); err != nil {
		h.Logger.Error("end impersonation: create admin session", "err", err)
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &sess.ImpersonatorUserID, Action: "admin.impersonate.end", Entity: "user",
		EntityID: fmt.Sprintf("%d", sess.UserID),
		Meta:     map[string]any{"impersonated_email": sess.Email},
	})
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

// ---- Forgot / Reset -----------------------------------------------------

type forgotViewData struct {
	captchaViewData
	VerifyMailbox bool
	Email         string
	Flash         string
	Error         string
	CSPNonce      string
	Lang          string
	Brand         Branding
}

func (h *AuthHandlers) renderForgot(w http.ResponseWriter, status int, d forgotViewData) {
	d.Flash, d.Error = i18n.Message(d.Lang, d.Flash), i18n.Message(d.Lang, d.Error)
	d.captchaViewData = h.captchaView()
	var buf bytes.Buffer
	if err := h.Templates.Render(&buf, "forgot.html.tmpl", d); err != nil {
		http.Error(w, "render failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (h *AuthHandlers) ForgotPage(w http.ResponseWriter, r *http.Request) {
	h.renderForgot(w, http.StatusOK, h.stampForgot(r, forgotViewData{}))
}

func (h *AuthHandlers) ForgotSubmit(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	if !middleware.ParseAuthForm(w, r) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	if email == "" {
		h.renderForgot(w, http.StatusBadRequest, h.stampForgot(r, forgotViewData{Error: i18n.T(lang, "forgot.required")}))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if !h.captchaOK(ctx, r) {
		h.renderForgot(w, http.StatusBadRequest, h.stampForgot(r, forgotViewData{Email: email, Error: i18n.T(lang, "err.captcha")}))
		return
	}
	db := h.DB()
	if db == nil {
		h.renderForgot(w, http.StatusServiceUnavailable, h.stampForgot(r, forgotViewData{Email: email, Error: i18n.T(lang, "forgot.unavailable")}))
		return
	}
	verify := r.URL.Query().Get("verify") == "1"
	flash := i18n.T(lang, "forgot.sent")
	if verify {
		flash = i18n.T(lang, "forgot.verify")
	}
	// Keep all account-dependent work off the response path. Copy only
	// the request metadata used for token issuance and auditing.
	select {
	case resetMailSlots <- struct{}{}:
		h.renderForgot(w, http.StatusOK, h.stampForgot(r, forgotViewData{Flash: flash}))
		meta := &http.Request{RemoteAddr: r.RemoteAddr, Header: http.Header{"User-Agent": {r.UserAgent()}}}
		base := context.WithoutCancel(r.Context())
		go func() {
			defer func() { <-resetMailSlots }()
			ctx, cancel := context.WithTimeout(base, 35*time.Second)
			defer cancel()
			if verify {
				h.sendMailboxVerification(ctx, db, email, lang)
				return
			}
			h.sendPasswordReset(ctx, db, meta, email, lang)
		}()
	default:
		w.Header().Set("Retry-After", "30")
		h.renderForgot(w, http.StatusServiceUnavailable, h.stampForgot(r, forgotViewData{Error: i18n.T(lang, "forgot.busy")}))
	}
}

var resetMailSlots = make(chan struct{}, 4)

func (h *AuthHandlers) sendPasswordReset(ctx context.Context, db *sql.DB, r *http.Request, email, lang string) {
	var (
		userID      int64
		storedEmail string
		fullName    sql.NullString
		isActive    bool
	)
	// MySQL compares email case- and accent-insensitively, so the submitted
	// address can match an account whose mailbox differs; the link goes to the
	// stored address only.
	err := db.QueryRowContext(ctx, "SELECT id, email, full_name, is_active FROM users WHERE email = ?", email).
		Scan(&userID, &storedEmail, &fullName, &isActive)
	if err == nil && isActive {
		token, terr := auth.CreateResetTokenIfDue(ctx, db, userID, storedEmail, clientIPFromReq(r))
		if terr == nil && token != "" && h.Mailer != nil {
			resetURL := strings.TrimRight(h.AppURL, "/") + "/auth/reset?token=" + token
			name := ""
			mailLang := i18n.Recipient(ctx, db, storedEmail, lang)
			if fullName.Valid && fullName.String != "" {
				name = fullName.String
			}
			if sendErr := h.Mailer.Send(ctx, storedEmail, i18n.T(mailLang, "reset.subject"), "password_reset", map[string]any{
				"Lang": mailLang, "Name": name, "AppName": "Hostyt Proxy", "ResetURL": resetURL, "ExpiresMin": int(auth.ResetTokenTTL.Minutes()),
			}); sendErr != nil {
				h.Logger.Warn("password reset email send", "err", sendErr, "user_id", userID)
			}
			audit.Write(ctx, db, h.Logger, r, audit.Entry{
				UserID: &userID, Action: "password_reset.requested", Entity: "auth", EntityID: email,
			})
		}
	}
}

type resetViewData struct {
	Verify        bool
	VerifyMailbox bool
	Token         string
	Error         string
	CSPNonce      string
	Lang          string
	Brand         Branding
}

func (h *AuthHandlers) renderReset(w http.ResponseWriter, status int, d resetViewData) {
	d.Error = i18n.Message(d.Lang, d.Error)
	var buf bytes.Buffer
	if err := h.Templates.Render(&buf, "reset.html.tmpl", d); err != nil {
		http.Error(w, "render failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (h *AuthHandlers) ResetPage(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("token")
	if tok == "" {
		http.Redirect(w, r, "/auth/forgot", http.StatusSeeOther)
		return
	}
	h.renderReset(w, http.StatusOK, h.stampReset(r, resetViewData{Token: tok}))
}

func (h *AuthHandlers) ResetSubmit(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	if !middleware.ParseAuthForm(w, r) {
		return
	}
	token := strings.TrimSpace(r.FormValue("token"))
	password := r.FormValue("password")
	confirm := r.FormValue("password_confirm")
	if token == "" || password == "" || confirm == "" {
		h.renderReset(w, http.StatusBadRequest, h.stampReset(r, resetViewData{Token: token, Error: i18n.T(lang, "reset.required")}))
		return
	}
	if password != confirm {
		h.renderReset(w, http.StatusBadRequest, h.stampReset(r, resetViewData{Token: token, Error: i18n.T(lang, "reset.mismatch")}))
		return
	}
	if msg := newPasswordError(lang, password); msg != "" {
		h.renderReset(w, http.StatusBadRequest, h.stampReset(r, resetViewData{Token: token, Error: msg}))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	db := h.DB()
	userID, newEpoch, revokedKeys, err := h.resetPassword(ctx, db, token, password)
	if errors.Is(err, auth.ErrResetTokenInvalid) {
		h.renderReset(w, http.StatusBadRequest, h.stampReset(r, resetViewData{Token: token, Error: i18n.T(lang, "reset.invalid")}))
		return
	}
	if errors.Is(err, errPasswordLoginDisabled) {
		h.renderReset(w, http.StatusForbidden, h.stampReset(r, resetViewData{Token: token, Error: i18n.T(lang, "reset.disabled")}))
		return
	}
	if err != nil {
		h.Logger.Error("password reset", "err", err)
		h.renderReset(w, http.StatusInternalServerError, h.stampReset(r, resetViewData{Token: token, Error: i18n.T(lang, "err.server")}))
		return
	}
	middleware.InvalidateAdmin2FACache(ctx, h.RDB, userID)
	h.Sessions.InvalidateUserOTPs(ctx, db, userID)
	// Committed: the epoch already blocks the old sessions, so the Redis purge
	// below is an optimisation, not the guarantee.
	h.Sessions.PublishEpoch(ctx, userID, newEpoch)
	killed, rerr := h.Sessions.PurgeUserSessions(ctx, userID)
	if rerr != nil {
		h.Logger.Error("password reset: session purge", "user", userID, "err", rerr)
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &userID, Action: "password_reset.completed", Entity: "auth", EntityID: fmt.Sprintf("%d", userID),
		Meta: map[string]any{"sessions_killed": killed, "api_keys_revoked": revokedKeys},
	})
	http.Redirect(w, r, "/auth/login?flash="+url.QueryEscape(i18n.T(lang, "reset.done")), http.StatusSeeOther)
}

// ---- Brute-force lockout (Redis-backed) --------------------------------
//
// Two independent buckets:
//   - per-email   bucket (slow): protects an account from horizontal scans.
//   - per-(email,IP) bucket (fast): the actual lock-out trigger. This is
//     what 429s a single attacker; the per-email count grows but does not
//     lock the legitimate user from a different network.
//
// The portal tightens the per-IP limit at the shared email threshold.
// The email count alone must never lock a user out.

const (
	loginFailIPLimit  = 10 // hard lock after 10 fails from one IP for an email
	loginFailMaxEmail = 50 // soft threshold across IPs
	loginFailDelay    = 2 * time.Second
)

// Issuing another ticket must preserve the account limit.
const twoFAFailLimit = 10

func (h *AuthHandlers) failKeyEmail(email string) string {
	return fmt.Sprintf("hpg:login:fail:email:%x", sha256.Sum256([]byte(email)))
}

func (h *AuthHandlers) failKeyEmailIP(email, ip string) string {
	return fmt.Sprintf("hpg:login:fail:%s:%x", security.AuthIPKey(ip), sha256.Sum256([]byte(email)))
}

// twoFAFailKey is the per-user 2FA failure counter, independent of any ticket.
func (h *AuthHandlers) twoFAFailKey(userID int64) string {
	return fmt.Sprintf("hpg:2fa:fail:%d", userID)
}

// clear2FAFails resets the per-user 2FA counter. Called ONLY on a successful
// 2FA verify - never on a fresh login/ticket, else the amplification returns.
func (h *AuthHandlers) clear2FAFails(ctx context.Context, userID int64) {
	if h.RDB == nil {
		return
	}
	key := h.twoFAFailKey(userID)
	_ = h.RDB.Del(ctx, key, key+":holds").Err()
}

// emailFailCount returns the shared per-email failure count across IPs.
func (h *AuthHandlers) emailFailCount(ctx context.Context, email string) int {
	if h.RDB == nil {
		return 0
	}
	n, err := h.RDB.Get(ctx, h.failKeyEmail(email)).Int()
	if err != nil {
		return 0
	}
	return n
}

// markTOTPConsumed records a successfully-used TOTP counter so the same code
// can't be replayed within its validity window. Returns false when the counter
// was already consumed (replay). Best-effort: Redis errors fall open.
func (h *AuthHandlers) markTOTPConsumed(ctx context.Context, userID int64, counter int64) bool {
	if h.RDB == nil {
		return true
	}
	key := fmt.Sprintf("hpg:totp:used:%d:%d", userID, counter)
	ok, err := h.RDB.SetNX(ctx, key, "1", 90*time.Second).Result()
	if err != nil {
		return true
	}
	return ok
}

func (h *AuthHandlers) locked(ctx context.Context, email, ip string) bool {
	return h.emailIPFailCount(ctx, email, ip) >= loginFailIPLimit
}

func (h *AuthHandlers) emailIPFailCount(ctx context.Context, email, ip string) int {
	if h.RDB == nil || ip == "" {
		return 0
	}
	n, err := h.RDB.Get(ctx, h.failKeyEmailIP(email, ip)).Int()
	if err != nil {
		return 0
	}
	return n
}

func (h *AuthHandlers) recordFail(ctx context.Context, email, ip string) {
	if h.RDB == nil {
		return
	}
	if ip != "" {
		_, _ = middleware.IncrWithTTL(ctx, h.RDB, h.failKeyEmailIP(email, ip), loginFailWindow)
	}
	_, _ = middleware.IncrWithTTL(ctx, h.RDB, h.failKeyEmail(email), loginFailWindow)
}

func (h *AuthHandlers) clearFails(ctx context.Context, email, ip string) {
	if h.RDB == nil {
		return
	}
	_ = h.RDB.Del(ctx, h.failKeyEmail(email)).Err()
	if ip != "" {
		_ = h.RDB.Del(ctx, h.failKeyEmailIP(email, ip)).Err()
	}
}

// ---- Pending 2FA tickets (short-lived Redis records) -------------------

// pending2FA carries only the identity of the challenge; Role/ClientID are
// display/audit hints and are never trusted when the session is minted.
// pending2FAVer is the ticket schema version; readPending2FA drops anything below it.
const pending2FAVer = 1

// Versioned like the session namespace: an old replica must not read a ticket
// whose epoch binding it does not understand.
const pending2FAKeyPrefix = "hpg:2fa2:"

type pending2FA struct {
	UserID   int64  `json:"u"`
	Email    string `json:"e"`
	Role     string `json:"r"`
	ClientID int64  `json:"c"`
	// Epoch binds the ticket to the credential state at issue time: any
	// demotion/deactivation/password change since then invalidates it.
	Epoch      int64 `json:"ep"`
	Generation int64 `json:"g"`
	// Ver rejects tickets minted before Epoch existed: those decode as epoch 0
	// and would match a user still at 0, re-opening the stale-ticket hole.
	Ver int `json:"tv"`
	// Via marks how the user reached the 2FA challenge ("password"|"oidc").
	// Audit relies on this so login.success Meta.via reflects the real entry
	// point even after a redirect-bounce through /auth/2fa.
	Via         string `json:"v,omitempty"`
	OIDCLoginID string `json:"oidc_login_id,omitempty"`
}

func (h *AuthHandlers) issuePending2FA(ctx context.Context, userID int64, email, role string, clientID int64, via ...string) (string, error) {
	return h.issuePending2FAAt(ctx, userID, email, role, clientID, epochUnbound, via...)
}

// issuePending2FAAt binds the ticket to the epoch proven by the credential.
func (h *AuthHandlers) issuePending2FAAt(ctx context.Context, userID int64, email, role string, clientID, proofEpoch int64, via ...string) (string, error) {
	if h.RDB == nil {
		return "", errors.New("2FA store unavailable")
	}
	id := make([]byte, 24)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	ticket := base64.RawURLEncoding.EncodeToString(id)
	v := "password"
	if len(via) > 0 && via[0] != "" {
		v = via[0]
	}
	db := h.DB()
	if db == nil {
		return "", errors.New("auth: no db")
	}
	var epoch, generation int64
	if err := db.QueryRowContext(ctx, "SELECT auth_epoch, trust_generation FROM users WHERE id = ?", userID).Scan(&epoch, &generation); err != nil {
		return "", err
	}
	if proofEpoch != epochUnbound && epoch != proofEpoch {
		return "", auth.ErrUserGone
	}
	payload := pending2FA{UserID: userID, Email: email, Role: role, ClientID: clientID, Epoch: epoch, Generation: generation, Ver: pending2FAVer, Via: v}
	payload.OIDCLoginID, _ = ctx.Value(oidcLoginKey{}).(string)
	b, _ := json.Marshal(payload)
	if err := h.RDB.Set(ctx, pending2FAKeyPrefix+ticket, b, pending2FATTL).Err(); err != nil {
		return "", err
	}
	return ticket, nil
}

func (h *AuthHandlers) readPending2FA(r *http.Request) (pending2FA, bool) {
	c, err := r.Cookie("hpg_2fa_pending")
	if err != nil || c.Value == "" || h.RDB == nil {
		return pending2FA{}, false
	}
	b, err := h.RDB.Get(r.Context(), pending2FAKeyPrefix+c.Value).Bytes()
	if err != nil {
		return pending2FA{}, false
	}
	var p pending2FA
	if err := json.Unmarshal(b, &p); err != nil {
		return pending2FA{}, false
	}
	if p.Ver < pending2FAVer {
		return pending2FA{}, false
	}
	return p, true
}

// claimsForPending re-reads the user behind a completed 2FA challenge. The
// ticket's cached claims are never used: a deleted, disabled, demoted or
// re-scoped user must not mint a session from a challenge issued earlier.
func (h *AuthHandlers) claimsForPending(ctx context.Context, w http.ResponseWriter, r *http.Request, pend pending2FA) (sessionClaims, bool) {
	c, err := loadSessionClaims(ctx, h.DB(), pend.UserID)
	if err != nil {
		h.denyStaleLogin(w, r, err)
		return sessionClaims{}, false
	}
	// An SSO jump decided its admin-login policy on pend.Role; a role rewritten
	// without an epoch bump (reseller deletion confines its users that way)
	// must not complete under the old decision.
	if c.Epoch != pend.Epoch || c.Generation != pend.Generation || (pend.Via == "sso" && c.Role != pend.Role) {
		audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
			UserID: &pend.UserID, Action: "2fa.stale_ticket", Entity: "auth", EntityID: pend.Email,
		})
		http.Redirect(w, r, "/auth/login?flash=Your+account+changed.+Please+sign+in+again.", http.StatusSeeOther)
		return sessionClaims{}, false
	}
	return c, true
}

// consumePending2FA deletes the ticket; true only for the one caller whose DEL
// removed it, so parallel successful proofs cannot mint two sessions.
func (h *AuthHandlers) consumePending2FA(r *http.Request) bool {
	c, err := r.Cookie("hpg_2fa_pending")
	if err != nil {
		return false
	}
	n, err := h.RDB.Del(r.Context(), pending2FAKeyPrefix+c.Value).Result()
	return err == nil && n == 1
}

// Only the expiry needs to travel with the MAC. The account state comes from the database.
func (h *AuthHandlers) signTrustToken(userID, epoch, generation, expiry int64) (string, error) {
	if h.State == nil {
		return "", errors.New("trust: state not wired")
	}
	key, err := h.State.DeriveKey("2fa-trust")
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	if _, err := fmt.Fprintf(mac, "2fa-trust:v1|%d|%d|%d|%d", userID, epoch, generation, expiry); err != nil {
		return "", err
	}
	return strconv.FormatInt(expiry, 10) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (h *AuthHandlers) verifyTrustToken(token string, userID, epoch, generation int64) bool {
	raw, _, ok := strings.Cut(token, ".")
	expiry, err := strconv.ParseInt(raw, 10, 64)
	if !ok || err != nil || expiry <= time.Now().Unix() {
		return false
	}
	want, err := h.signTrustToken(userID, epoch, generation, expiry)
	return err == nil && hmac.Equal([]byte(token), []byte(want))
}

// issueTrustCookie writes hpg_2fa_trust to the response with a 30d TTL.
// Best-effort: signing failure just skips it (user will see 2FA again).
func (h *AuthHandlers) issueTrustCookie(w http.ResponseWriter, r *http.Request, userID, epoch, generation int64) {
	expires := time.Now().Add(trustDeviceTTL)
	token, err := h.signTrustToken(userID, epoch, generation, expires.Unix())
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: trustCookie, Value: token, Path: "/", HttpOnly: true,
		Secure: h.Sessions.SecureForRequest(r), SameSite: http.SameSiteLaxMode,
		Expires: expires,
	})
}

// clientIPFromReq is a thin alias kept for handler readability. All client
// IP attribution flows through internal/security.ClientIP - the single
// trusted source after chimw.RealIP + CloudflareIP middlewares have run.
func clientIPFromReq(r *http.Request) string { return security.ClientIP(r) }

// firstNonEmpty returns the first non-empty string from the arguments.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// ---- OIDC --------------------------------------------------------------

// Only the server-side callback and pending 2FA ticket carry a login ID.
type oidcLoginKey struct{}

const oidcVerifiedLogin = "oidc.verified_login"

const oidcStateTTL = 10 * time.Minute

// OIDCStart redirects the browser to the IdP authorization endpoint.
// State + nonce are stored in Redis with a short TTL and a matching
// cookie so the callback can verify CSRF + replay.
func (h *AuthHandlers) OIDCStart(w http.ResponseWriter, r *http.Request) {
	h.startOIDC(w, r, false)
}

// PortalPasswordStart requires a fresh proof from the client's existing IdP.
func (h *AuthHandlers) PortalPasswordStart(w http.ResponseWriter, r *http.Request) {
	h.startOIDC(w, r, true)
}

func (h *AuthHandlers) startOIDC(w http.ResponseWriter, r *http.Request, portalPassword bool) {
	if h.OIDC == nil {
		http.Error(w, "oidc not wired", http.StatusServiceUnavailable)
		return
	}
	if h.RDB == nil || h.Sessions == nil {
		http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	authURL, state, nonce, verifier, cfg, err := h.OIDC.AuthURL(ctx)
	if err != nil {
		h.Logger.Warn("oidc start", "err", err)
		// Redirect to login with a friendly flash instead of a blank error
		// page so the operator sees "issuer unreachable" in-context.
		http.Redirect(w, r, "/auth/login?flash=SSO+unavailable%3A+"+url.QueryEscape(sanitizeErr(err)), http.StatusSeeOther)
		return
	}
	statePayload := map[string]string{"nonce": nonce, "verifier": verifier, "login_id": cfg.LoginID}
	if portalPassword {
		if !h.preparePortalPassword(ctx, w, r, statePayload) {
			return
		}
	} else if !h.providerStart(ctx, w, r, "oidc", statePayload) {
		return
	}
	payload, _ := json.Marshal(statePayload)
	if err := h.RDB.Set(ctx, "hpg:oidc:"+state, payload, oidcStateTTL).Err(); err != nil {
		http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
		return
	}
	// Cookie keeps the state value so the callback can look it up.
	http.SetCookie(w, &http.Cookie{
		Name: "hpg_oidc_state", Value: state, Path: "/", HttpOnly: true,
		Secure: h.Sessions.SecureForRequest(r), SameSite: http.SameSiteLaxMode,
		Expires: time.Now().Add(oidcStateTTL),
	})
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

// OIDCCallback exchanges the code, verifies the ID token, upserts a
// local user, and creates a session.
func (h *AuthHandlers) OIDCCallback(w http.ResponseWriter, r *http.Request) {
	if h.OIDC == nil {
		http.Error(w, "oidc not wired", http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	if errStr := q.Get("error"); errStr != "" {
		http.Redirect(w, r, "/auth/login?flash=OIDC+sign-in+failed", http.StatusSeeOther)
		return
	}
	state := q.Get("state")
	code := q.Get("code")
	if state == "" || code == "" {
		http.Error(w, "missing state/code", http.StatusBadRequest)
		return
	}
	cookie, err := r.Cookie("hpg_oidc_state")
	if err != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		http.Error(w, "state mismatch", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	if h.RDB == nil || h.Sessions == nil {
		http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
		return
	}
	stored, err := h.RDB.GetDel(ctx, "hpg:oidc:"+state).Bytes()
	if err != nil {
		http.Error(w, "state expired", http.StatusForbidden)
		return
	}
	var s struct {
		LoginID            string `json:"login_id,omitempty"`
		Nonce              string `json:"nonce"`
		Verifier           string `json:"verifier"`
		LinkUserID         string `json:"link_user_id,omitempty"`
		LinkSession        string `json:"link_session,omitempty"`
		PortalPasswordHash string `json:"portal_password_hash,omitempty"`
	}
	if err := json.Unmarshal(stored, &s); err != nil {
		http.Error(w, "invalid state", http.StatusForbidden)
		return
	}

	info, cfg, err := h.OIDC.Exchange(ctx, code, s.Nonce, s.Verifier, s.LoginID)
	if err != nil {
		h.Logger.Warn("oidc exchange", "err", err)
		http.Redirect(w, r, "/auth/login?flash=SSO+sign-in+failed%3A+"+url.QueryEscape(sanitizeErr(err)), http.StatusSeeOther)
		return
	}

	db := h.DB()
	// NFKC + lowercase + strip BOM so Unicode lookalikes (Cyrillic А vs
	// Latin A, full-width letters) don't create sibling-admin accounts.
	email := strings.ToLower(xnorm.NFKC.String(info.Email))

	// Link flow: user is already logged in and wants to add this OIDC
	// provider as an additional login method.
	if s.LinkUserID != "" {
		h.Sessions.ClearCookie(w, r, "hpg_oidc_state")
		linkUID, linkErr := strconv.ParseInt(s.LinkUserID, 10, 64)
		if linkErr != nil {
			http.Error(w, "invalid link state", http.StatusBadRequest)
			return
		}
		// Re-validate at callback: the state alone is not authority to link. The
		// caller must STILL be logged in as that same user. Blocks linking onto a
		// victim via a stale/shared-browser state, a forged ?link=1 start, or an
		// IdP-session mixup - any of which would otherwise add a login path.
		sess, _ := h.Sessions.Load(ctx, r)
		if sess == nil || sess.UserID != linkUID || !loginProofMatches(sess.CSRFToken, s.LinkSession) {
			audit.Write(ctx, db, h.Logger, r, audit.Entry{
				Action: "oauth.link.denied", Entity: "user", EntityID: s.LinkUserID,
				Meta: map[string]any{"reason": "session_mismatch", "issuer": info.Issuer},
			})
			http.Redirect(w, r, "/auth/login?flash=Please+sign+in+again+to+link+a+provider", http.StatusSeeOther)
			return
		}
		h.oidcLinkIdentity(ctx, w, r, db, sess, info, cfg.AllowUnverifiedEmail)
		return
	}

	// Refuse OIDC sign-in when the IdP says the email isn't verified. Without
	// this gate a public-signup IdP (Authentik with self-registration, Google
	// Workspace test tenant, generic OIDC) lets anyone register
	// `victim@panel.example.com` on that issuer and take over the matching
	// local account.
	if !info.EmailVerified && !cfg.AllowUnverifiedEmail {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			Action: "oidc.login.denied", Entity: "auth", EntityID: email,
			Meta: map[string]any{"reason": "email_unverified", "issuer": info.Issuer},
		})
		http.Redirect(w, r, "/auth/login?flash=Email+not+verified+at+identity+provider", http.StatusSeeOther)
		return
	}

	// Password setup must never fall back to matching by email or create a link.
	if s.PortalPasswordHash != "" {
		h.Sessions.ClearCookie(w, r, "hpg_oidc_state")
		h.portalPasswordCallback(ctx, w, r, portalPasswordProof{
			Session: s.LinkSession, Issuer: info.Issuer, Subject: info.Subject, Hash: s.PortalPasswordHash,
		})
		return
	}

	// Authoritative identity lookup: an explicitly linked provider+issuer+subject
	// in oauth_identities owns the account, even if its email differs from this
	// callback's email claim. Without this a linked identity is counted as a
	// login method but can never actually authenticate (it would only match by
	// email, which a linked second provider need not share).
	var (
		userID        int64
		proofEpoch    int64
		role          string
		isActive      bool
		emailVerified bool
	)
	linkedUID, linkLookupErr := linkedIdentityOwner(ctx, db, "oidc", info.Issuer, info.Subject)
	// Fail closed: a real error on the authoritative identity table (schema drift,
	// transient DB) must NOT degrade to email-based login - that would bypass
	// linked-provider ownership. Only a clean "no such row" may fall back to email.
	if linkLookupErr != nil && !errors.Is(linkLookupErr, sql.ErrNoRows) {
		h.Logger.Error("oidc identity lookup", "err", linkLookupErr, "issuer", info.Issuer)
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			Action: "oidc.login.denied", Entity: "auth", EntityID: email,
			Meta: map[string]any{"reason": "identity_lookup_error", "issuer": info.Issuer},
		})
		http.Redirect(w, r, "/auth/login?flash=SSO+temporarily+unavailable", http.StatusSeeOther)
		return
	}
	var queryErr error
	if linkLookupErr == nil && linkedUID > 0 {
		// Resolve the owning user by id, not email.
		queryErr = db.QueryRowContext(ctx,
			"SELECT id, role, is_active, email_verified, auth_epoch FROM users WHERE id = ? LIMIT 1", linkedUID,
		).Scan(&userID, &role, &isActive, &emailVerified, &proofEpoch)
	} else {
		// No linked identity. Fall back to email lookup.
		queryErr = db.QueryRowContext(ctx,
			"SELECT id, role, is_active, email_verified, auth_epoch FROM users WHERE email = ? LIMIT 1", email,
		).Scan(&userID, &role, &isActive, &emailVerified, &proofEpoch)
	}
	if errors.Is(queryErr, sql.ErrNoRows) {
		if !cfg.AutoProvision {
			audit.Write(ctx, db, h.Logger, r, audit.Entry{
				Action: "oidc.login.denied", Entity: "auth", EntityID: email,
				Meta: map[string]any{"reason": "auto_provision_disabled", "issuer": info.Issuer},
			})
			http.Redirect(w, r, "/auth/login?flash=No+account+for+this+email.+Ask+an+admin+to+create+one.", http.StatusSeeOther)
			return
		}
		// Unset or unexpected -> client, the least-privileged role. The
		// settings save already refuses admin with auto-provision.
		role = cfg.DefaultRole
		if role != "support" && role != "client" {
			role = "client"
		}
		full := info.Name
		if full == "" {
			full = email
		}
		uid, ierr := provisionSSOUser(ctx, db, email, role, full, info.EmailVerified, "oidc", info.Subject, info.Email, info.Issuer)
		if ierr != nil {
			h.Logger.Error("oidc auto-provision", "err", ierr)
			http.Redirect(w, r, "/auth/login?flash=Provisioning+failed", http.StatusSeeOther)
			return
		}
		userID = uid
		linkedUID = uid
		isActive = true
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &userID, Action: "oidc.user.provisioned", Entity: "user",
			EntityID: fmt.Sprintf("%d", userID),
			Meta:     map[string]any{"email": email, "issuer": info.Issuer, "role": role},
		})
	} else if queryErr != nil {
		h.Logger.Error("oidc user lookup", "err", queryErr)
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	} else if linkedUID > 0 {
		// User resolved via authoritative oauth_identities row - no further checks needed.
	} else {
		// Email-based lookup; this subject+issuer is not yet in oauth_identities.
		// AUTH-02: refuse to adopt an UNVERIFIED local row via email. A
		// self-registered account (email_verified=0) is attacker-chosen; adopting
		// it by email would hand the attacker whatever the OIDC login grants.
		if !emailVerified {
			audit.Write(ctx, db, h.Logger, r, audit.Entry{
				UserID: &userID, Action: "oidc.login.denied", Entity: "auth", EntityID: email,
				Meta: map[string]any{"reason": "local_email_unverified", "issuer": info.Issuer},
			})
			http.Redirect(w, r, "/auth/login?flash=Verify+your+email+before+signing+in+with+SSO", http.StatusSeeOther)
			return
		}
		// Reject if this user already has a DIFFERENT oidc identity linked -
		// prevents email-claim takeover from a second IdP.
		var existingSubj, existingIss sql.NullString
		idErr := db.QueryRowContext(ctx,
			`SELECT subject, issuer FROM oauth_identities WHERE user_id = ? AND provider = 'oidc' LIMIT 1`,
			userID,
		).Scan(&existingSubj, &existingIss)
		if idErr != nil && !errors.Is(idErr, sql.ErrNoRows) {
			h.Logger.Error("oidc identity check", "err", idErr, "user_id", userID)
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		if idErr == nil && existingSubj.Valid && existingSubj.String != "" {
			// User has a different OIDC identity - deny to prevent takeover.
			if existingSubj.String != info.Subject || existingIss.String != info.Issuer {
				audit.Write(ctx, db, h.Logger, r, audit.Entry{
					UserID: &userID, Action: "oidc.login.denied", Entity: "auth", EntityID: email,
					Meta: map[string]any{"reason": "subject_issuer_mismatch", "expected_issuer": existingIss.String, "got_issuer": info.Issuer},
				})
				http.Redirect(w, r, "/auth/login?flash=OIDC+identity+does+not+match+the+account+previously+linked", http.StatusSeeOther)
				return
			}
		}
		// First-time link: SaveIdentity below will atomically claim via unique constraint.
	}

	if !isActive {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &userID, Action: "oidc.login.denied", Entity: "auth", EntityID: email,
			Meta: map[string]any{"reason": "disabled"},
		})
		http.Redirect(w, r, "/auth/login?flash=Account+disabled", http.StatusSeeOther)
		return
	}

	ctx = context.WithValue(ctx, oidcLoginKey{}, s.LoginID)
	ident := providerIdentity{"oidc", info.Subject, info.Email, info.Issuer}
	h.Sessions.ClearCookie(w, r, "hpg_oidc_state")
	proofEpoch, ok := h.prepareProviderLogin(ctx, w, r, userID, proofEpoch, role, email, ident, linkedUID == 0)
	if !ok {
		return
	}

	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &userID, Action: "oidc.login.success", Entity: "auth", EntityID: email,
		Meta: map[string]any{"issuer": info.Issuer, "role": role},
	})
	h.finalizeLoginAt(ctx, w, r, userID, proofEpoch, 0, "oidc", "sso")
}

// oidcLinkIdentity handles the account-linking branch of OIDCCallback. The
// user is already authenticated (linkUID came from their session); we add the
// OIDC subject to oauth_identities and redirect back to their account page.
func (h *AuthHandlers) oidcLinkIdentity(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	db *sql.DB,
	sess *auth.Session,
	info hpgoidc.UserInfo,
	allowUnverified bool,
) {
	linkUID := sess.UserID
	// Email verification gate - same as the normal login flow.
	if !info.EmailVerified && !allowUnverified {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &linkUID, Action: "oauth.link.denied", Entity: "user",
			EntityID: fmt.Sprintf("%d", linkUID),
			Meta:     map[string]any{"reason": "email_unverified", "provider": "oidc", "issuer": info.Issuer},
		})
		returnURL := oidcLinkReturnURL(r, linkUID)
		http.Redirect(w, r, returnURL+"?err=Email+not+verified+at+identity+provider", http.StatusSeeOther)
		return
	}

	// Refuse if this subject+issuer pair is already linked to a DIFFERENT user.
	var existingUID int64
	err := db.QueryRowContext(ctx,
		`SELECT user_id FROM oauth_identities WHERE provider = 'oidc' AND issuer = ? AND subject = ? LIMIT 1`,
		info.Issuer, info.Subject,
	).Scan(&existingUID)
	if err == nil && existingUID != linkUID {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &linkUID, Action: "oauth.link.denied", Entity: "user",
			EntityID: fmt.Sprintf("%d", linkUID),
			Meta:     map[string]any{"reason": "subject_taken", "provider": "oidc", "issuer": info.Issuer},
		})
		returnURL := oidcLinkReturnURL(r, linkUID)
		http.Redirect(w, r, returnURL+"?err=This+OIDC+account+is+already+linked+to+another+user", http.StatusSeeOther)
		return
	}

	ident := providerIdentity{"oidc", info.Subject, info.Email, info.Issuer}
	if _, linkErr := h.saveProviderIdentity(ctx, linkUID, sess.Epoch, ident, false, sess); linkErr != nil {
		h.Logger.Error("oauth link save", "err", linkErr, "user_id", linkUID)
		returnURL := oidcLinkReturnURL(r, linkUID)
		// A concurrent link can take the subject between the precheck above and
		// this write; SaveIdentity refuses to steal it and reports the conflict.
		msg := "Link+failed"
		if errors.Is(linkErr, ErrIdentityOwnedByOther) {
			msg = "This+OIDC+account+is+already+linked+to+another+user"
		}
		http.Redirect(w, r, returnURL+"?err="+msg, http.StatusSeeOther)
		return
	}

	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &linkUID, Action: "oauth.link", Entity: "user",
		EntityID: fmt.Sprintf("%d", linkUID),
		Meta: map[string]any{
			"provider": "oidc",
			"issuer":   info.Issuer,
			"email":    info.Email,
		},
	})
	returnURL := oidcLinkReturnURL(r, linkUID)
	http.Redirect(w, r, returnURL+"?flash=OIDC+provider+linked", http.StatusSeeOther)
}

// oidcLinkReturnURL picks the correct account page based on the session role.
// Falls back to /admin/account when role cannot be determined.
func oidcLinkReturnURL(r *http.Request, _ int64) string {
	// Session role is available from the middleware context.
	if sess := middleware.SessionFromContext(r.Context()); sess != nil {
		if sess.Role == "client" {
			return "/app/account"
		}
	}
	return "/admin/account"
}

// SSOJump handles GET /auth/sso/jump - signed jump-login from external systems
// (FOSSBilling, etc.). Validates HMAC-SHA256 token, then creates a session.
func (h *AuthHandlers) SSOJump(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	db := h.DB()
	if db == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	// Feature flag - return 404 to hide the endpoint when disabled.
	var enabledVal string
	_ = db.QueryRowContext(ctx,
		"SELECT value FROM settings WHERE `key` = 'sso_jump.enabled' LIMIT 1",
	).Scan(&enabledVal)
	if enabledVal != "1" {
		http.NotFound(w, r)
		return
	}

	q := r.URL.Query()
	email := strings.ToLower(strings.TrimSpace(q.Get("email")))
	expStr := q.Get("exp")
	sig := strings.ToLower(strings.TrimSpace(q.Get("sig")))

	// Basic format validation before any DB or crypto work.
	if email == "" || expStr == "" || sig == "" {
		http.Error(w, "missing parameters", http.StatusBadRequest)
		return
	}
	if !ssoJumpEmailRe.MatchString(email) {
		http.Error(w, "invalid email format", http.StatusBadRequest)
		return
	}
	if !ssoJumpSigRe.MatchString(sig) {
		http.Error(w, "invalid sig format", http.StatusBadRequest)
		return
	}

	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		http.Error(w, "invalid exp", http.StatusBadRequest)
		return
	}

	now := time.Now().UTC()
	exp := time.Unix(expUnix, 0).UTC()

	// Window: not expired + not suspiciously far in the future (replay guard).
	if exp.Before(now) {
		http.Error(w, "token expired", http.StatusForbidden)
		return
	}
	if exp.After(now.Add(600 * time.Second)) {
		http.Error(w, "exp too far in future", http.StatusForbidden)
		return
	}

	// Load and decrypt the shared secret.
	var secretEnc string
	_ = db.QueryRowContext(ctx,
		"SELECT value FROM settings WHERE `key` = 'sso_jump.secret_e2' LIMIT 1",
	).Scan(&secretEnc)
	if secretEnc == "" || h.State == nil {
		h.Logger.Warn("sso_jump: no secret configured")
		http.Error(w, "sso jump not configured", http.StatusForbidden)
		return
	}
	secretPlain, err := h.State.Decrypt(secretEnc)
	if err != nil || secretPlain == "" {
		h.Logger.Error("sso_jump: decrypt secret failed", "err", err)
		http.Error(w, "sso jump misconfigured", http.StatusForbidden)
		return
	}

	// Recompute HMAC and compare in constant time.
	message := fmt.Sprintf("email=%s&exp=%s", url.QueryEscape(email), expStr)
	mac := hmac.New(sha256.New, []byte(secretPlain))
	mac.Write([]byte(message))
	expected := mac.Sum(nil)
	sigBytes, err := hex.DecodeString(sig)
	if err != nil || !hmac.Equal(sigBytes, expected) {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			Action: "sso_jump.denied", Entity: "auth", EntityID: email,
			Meta: map[string]any{"reason": "invalid_sig"},
		})
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Replay protection: nonce stored in Redis with TTL until exp+60s.
	if h.RDB == nil || h.Sessions == nil {
		http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
		return
	}
	nonceKey := "sso_jump:nonce:" + sig
	ttl := time.Until(exp) + 60*time.Second
	set, err := h.RDB.SetNX(ctx, nonceKey, "1", ttl).Result()
	if err != nil {
		h.Logger.Error("sso_jump: redis setnx", "err", err)
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	if !set {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			Action: "sso_jump.denied", Entity: "auth", EntityID: email,
			Meta: map[string]any{"reason": "replay"},
		})
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Look up user by email.
	var (
		userID   int64
		role     string
		clientID int64
		isActive bool
		// epoch binds the role decided on below: a promotion that lands before
		// the session or 2FA ticket exists bumps it and voids this jump.
		epoch int64
	)
	err = db.QueryRowContext(ctx,
		`SELECT u.id, u.role, COALESCE(c.id, 0), u.is_active, u.auth_epoch
		   FROM users u LEFT JOIN clients c ON c.user_id = u.id AND u.role = 'client'
		  WHERE LOWER(u.email) = ? LIMIT 1`,
		email,
	).Scan(&userID, &role, &clientID, &isActive, &epoch)
	if err != nil {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			Action: "sso_jump.denied", Entity: "auth", EntityID: email,
			Meta: map[string]any{"reason": "unknown_user"},
		})
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !isActive {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &userID, Action: "sso_jump.denied", Entity: "auth", EntityID: email,
			Meta: map[string]any{"reason": "disabled"},
		})
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Billing integrations may sign in clients by default.
	if role != "client" {
		var allowAdmin string
		err = db.QueryRowContext(ctx,
			"SELECT value FROM settings WHERE `key` = 'sso_jump.allow_admin_login' LIMIT 1",
		).Scan(&allowAdmin)
		if err != nil || allowAdmin != "1" {
			audit.Write(ctx, db, h.Logger, r, audit.Entry{
				UserID: &userID, Action: "sso_jump.denied", Entity: "auth", EntityID: email,
				Meta: map[string]any{"reason": "admin_blocked"},
			})
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}

	// Enrolled 2FA must still be presented: the SSO-jump token is a single
	// factor (a shared HMAC secret travelling in billing rotate flows), so on
	// its own it would let anyone holding that secret bypass an admin's TOTP
	// and RequireAdmin2FA. Mirror the password path: if a second factor is
	// enrolled, bounce through /auth/2fa instead of minting a full session.
	challenge, err := loginOTPRequired(ctx, db, userID, epoch, email)
	if err != nil {
		http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
		return
	}
	if challenge {
		if !h.startLogin2FA(ctx, w, r, userID, epoch, clientID, email, role, "sso") {
			return
		}
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &userID, Action: "sso_jump.2fa_required", Entity: "auth", EntityID: email,
			Meta: map[string]any{"role": role, "ip": security.ClientIP(r)},
		})
		return
	}

	claims, cerr := loadSessionClaims(ctx, db, userID)
	if cerr == nil && (claims.Epoch != epoch || claims.Role != role) {
		cerr = auth.ErrUserGone
	}
	if cerr != nil {
		h.Logger.Error("sso_jump: claim load", "err", cerr)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if h.requirePasskey(ctx, w, r, claims, "sso") {
		return
	}
	if _, err := h.Sessions.Create(ctx, w, r, newSessionFor(claims)); err != nil {
		h.Logger.Error("sso_jump: session create", "err", err)
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	_, _ = db.ExecContext(ctx, "UPDATE users SET last_login_at = NOW() WHERE id = ?", userID)
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &userID, Action: "sso_jump.success", Entity: "auth", EntityID: email,
		Meta: map[string]any{"role": role, "ip": security.ClientIP(r)},
	})

	http.Redirect(w, r, loginHome(role), http.StatusSeeOther)
}

// ssoJumpEmailRe and ssoJumpSigRe are pre-compiled for SSOJump validation.
var (
	ssoJumpEmailRe = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
	ssoJumpSigRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ---- SMS OTP challenge -------------------------------------------------

type smsOTPViewData struct {
	Error    string
	CSPNonce string
	Lang     string
	Brand    Branding
}

// startSMSOTPChallenge generates a code, sends it via SMS, stores the hash
// in Redis, sets a cookie, and redirects to /auth/sms-otp.
func (h *AuthHandlers) startSMSOTPChallenge(ctx context.Context, w http.ResponseWriter, r *http.Request, db *sql.DB, userID int64, email, role string, clientID int64) error {
	pending, err := h.issuePending2FA(ctx, userID, email, role, clientID)
	if err != nil {
		return err
	}
	otpTicket, err := h.sendLoginOTP(ctx, r, userID, "sms")
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: "hpg_2fa_pending", Value: pending, Path: "/", HttpOnly: true,
		Secure: h.Sessions.SecureForRequest(r), SameSite: http.SameSiteLaxMode,
		Expires: time.Now().Add(pending2FATTL),
	})
	http.SetCookie(w, &http.Cookie{
		Name: "hpg_smsotp", Value: otpTicket, Path: "/", HttpOnly: true,
		Secure: h.Sessions.SecureForRequest(r), SameSite: http.SameSiteLaxMode,
		Expires: time.Now().Add(auth.SMSOTPTTLSeconds * time.Second),
	})
	http.Redirect(w, r, "/auth/sms-otp", http.StatusSeeOther)
	return nil
}

func (h *AuthHandlers) SMSOTPChallenge(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie("hpg_smsotp"); err != nil {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	nonce, lang := authBase(r)
	d := smsOTPViewData{CSPNonce: nonce, Lang: lang}
	if db := h.DB(); db != nil {
		d.Brand = LoadBranding(r.Context(), db)
	}
	h.renderSMSOTP(w, http.StatusOK, d)
}

func (h *AuthHandlers) SMSOTPVerify(w http.ResponseWriter, r *http.Request) {
	if !middleware.ParseAuthForm(w, r) {
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))

	otpCookie, err := r.Cookie("hpg_smsotp")
	if err != nil || otpCookie.Value == "" {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	pend, ok := h.readPending2FA(r)
	if !ok {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	if code == "" {
		http.Error(w, "Enter a code.", http.StatusBadRequest)
		return
	}
	// Only a factor that is still enrolled may complete the login (same rule
	// as TOTPVerify): disabling it must void codes sent before the change.
	if _, hasSMS, _, _, _ := h.twoFAOptions(ctx, pend.UserID); !hasSMS {
		h.Sessions.ClearCookie(w, r, "hpg_smsotp")
		http.Redirect(w, r, "/auth/login?flash=That+method+is+not+enabled+for+this+account", http.StatusSeeOther)
		return
	}

	ticket := pending2FATicket(r)
	allowed, last := h.reserve2FA(ctx, pend.UserID, ticket, "")
	if !allowed {
		h.consumePending2FA(r)
		h.Sessions.ClearCookie(w, r, "hpg_smsotp")
		http.Redirect(w, r, "/auth/login?flash=Too+many+failed+codes", http.StatusSeeOther)
		return
	}

	userID, err := auth.VerifySMSOTP(ctx, h.RDB, otpCookie.Value, code)
	if err != nil || userID != pend.UserID {
		nonce, lang := authBase(r)
		d := smsOTPViewData{Error: "Invalid or expired code.", CSPNonce: nonce, Lang: lang}
		if db := h.DB(); db != nil {
			d.Brand = LoadBranding(r.Context(), db)
		}
		audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
			UserID: &pend.UserID, Action: "2fa.sms.fail", Entity: "auth", EntityID: pend.Email,
		})
		h.Metrics.OTPAttempt("sms", "fail")
		if last {
			h.consumePending2FA(r)
			h.Sessions.ClearCookie(w, r, "hpg_smsotp")
			http.Redirect(w, r, "/auth/login?flash=Too+many+failed+codes", http.StatusSeeOther)
			return
		}
		h.renderSMSOTP(w, http.StatusUnauthorized, d)
		return
	}

	// Consume both cookies.
	if !h.consumePending2FA(r) {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	h.clearAttempts(ctx, ticket)
	h.clear2FAFails(ctx, pend.UserID)
	h.Sessions.ClearCookie(w, r, "hpg_smsotp")

	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &pend.UserID, Action: "2fa.sms.success", Entity: "auth", EntityID: pend.Email,
	})
	h.Metrics.OTPAttempt("sms", "success")
	claims, ok2 := h.claimsForPending(ctx, w, r, pend)
	if !ok2 {
		return
	}
	h.finalizeLoginClaims(ctx, w, r, claims, pendViaOrPassword(pend), "sms", pend.OIDCLoginID)
}

func (h *AuthHandlers) renderSMSOTP(w http.ResponseWriter, status int, d smsOTPViewData) {
	d.Error = i18n.Message(d.Lang, d.Error)
	var buf bytes.Buffer
	if err := h.Templates.Render(&buf, "sms_otp_challenge.html.tmpl", d); err != nil {
		h.Logger.Error("render sms otp", "err", err)
		http.Error(w, "render failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// ---- Email OTP challenge ------------------------------------------------

type emailOTPViewData struct {
	Error    string
	CSPNonce string
	Lang     string
	Brand    Branding
}

// startEmailOTPChallenge generates a code, emails it, stores the hash in
// Redis, sets a cookie, and redirects to /auth/email-otp.
func (h *AuthHandlers) startEmailOTPChallenge(ctx context.Context, w http.ResponseWriter, r *http.Request, db *sql.DB, userID int64, email, role string, clientID int64) error {
	if h.Mailer == nil {
		return fmt.Errorf("mailer not wired")
	}
	var fullName sql.NullString
	_ = db.QueryRowContext(ctx, "SELECT full_name FROM users WHERE id = ?", userID).Scan(&fullName)
	code, err := auth.GenerateEmailOTP()
	if err != nil {
		return err
	}
	pending, err := h.issuePending2FA(ctx, userID, email, role, clientID)
	if err != nil {
		return err
	}
	otpTicket, err := auth.StoreEmailOTP(ctx, h.RDB, userID, code)
	if err != nil {
		return err
	}
	name := ""
	if fullName.Valid {
		name = fullName.String
	}
	if err := sendOTPEmail(ctx, h.Mailer, db, r, email, name, code,
		"otp.login_title",
		"otp.login_intro",
		int(auth.EmailOTPTTLSeconds/60)); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: "hpg_2fa_pending", Value: pending, Path: "/", HttpOnly: true,
		Secure: h.Sessions.SecureForRequest(r), SameSite: http.SameSiteLaxMode,
		Expires: time.Now().Add(pending2FATTL),
	})
	http.SetCookie(w, &http.Cookie{
		Name: "hpg_emailotp", Value: otpTicket, Path: "/", HttpOnly: true,
		Secure: h.Sessions.SecureForRequest(r), SameSite: http.SameSiteLaxMode,
		Expires: time.Now().Add(auth.EmailOTPTTLSeconds * time.Second),
	})
	http.Redirect(w, r, "/auth/email-otp", http.StatusSeeOther)
	return nil
}

func (h *AuthHandlers) EmailOTPChallenge(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie("hpg_emailotp"); err != nil {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	nonce, lang := authBase(r)
	d := emailOTPViewData{CSPNonce: nonce, Lang: lang}
	if db := h.DB(); db != nil {
		d.Brand = LoadBranding(r.Context(), db)
	}
	h.renderEmailOTP(w, http.StatusOK, d)
}

func (h *AuthHandlers) EmailOTPVerify(w http.ResponseWriter, r *http.Request) {
	if !middleware.ParseAuthForm(w, r) {
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	otpCookie, err := r.Cookie("hpg_emailotp")
	if err != nil || otpCookie.Value == "" {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	pend, ok := h.readPending2FA(r)
	if !ok {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if code == "" {
		http.Error(w, "Enter a code.", http.StatusBadRequest)
		return
	}
	// Only a factor that is still enrolled may complete the login (same rule
	// as TOTPVerify): disabling it must void codes sent before the change.
	if _, _, hasEmail, _, _ := h.twoFAOptions(ctx, pend.UserID); !hasEmail {
		h.Sessions.ClearCookie(w, r, "hpg_emailotp")
		http.Redirect(w, r, "/auth/login?flash=That+method+is+not+enabled+for+this+account", http.StatusSeeOther)
		return
	}

	ticket := pending2FATicket(r)
	allowed, last := h.reserve2FA(ctx, pend.UserID, ticket, "")
	if !allowed {
		h.consumePending2FA(r)
		h.Sessions.ClearCookie(w, r, "hpg_emailotp")
		http.Redirect(w, r, "/auth/login?flash=Too+many+failed+codes", http.StatusSeeOther)
		return
	}
	userID, err := auth.VerifyEmailOTP(ctx, h.RDB, otpCookie.Value, code)
	if err != nil || userID != pend.UserID {
		nonce, lang := authBase(r)
		d := emailOTPViewData{Error: "Invalid or expired code.", CSPNonce: nonce, Lang: lang}
		if db := h.DB(); db != nil {
			d.Brand = LoadBranding(r.Context(), db)
		}
		audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
			UserID: &pend.UserID, Action: "2fa.email.fail", Entity: "auth", EntityID: pend.Email,
		})
		h.Metrics.OTPAttempt("email", "fail")
		if last {
			h.consumePending2FA(r)
			h.Sessions.ClearCookie(w, r, "hpg_emailotp")
			http.Redirect(w, r, "/auth/login?flash=Too+many+failed+codes", http.StatusSeeOther)
			return
		}
		h.renderEmailOTP(w, http.StatusUnauthorized, d)
		return
	}
	if !h.consumePending2FA(r) {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	h.clearAttempts(ctx, ticket)
	h.clear2FAFails(ctx, pend.UserID)
	h.Sessions.ClearCookie(w, r, "hpg_emailotp")
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &pend.UserID, Action: "2fa.email.success", Entity: "auth", EntityID: pend.Email,
	})
	h.Metrics.OTPAttempt("email", "success")
	claims, ok2 := h.claimsForPending(ctx, w, r, pend)
	if !ok2 {
		return
	}
	h.finalizeLoginClaims(ctx, w, r, claims, pendViaOrPassword(pend), "email", pend.OIDCLoginID)
}

func (h *AuthHandlers) renderEmailOTP(w http.ResponseWriter, status int, d emailOTPViewData) {
	d.Error = i18n.Message(d.Lang, d.Error)
	var buf bytes.Buffer
	if err := h.Templates.Render(&buf, "email_otp_challenge.html.tmpl", d); err != nil {
		h.Logger.Error("render email otp", "err", err)
		http.Error(w, "render failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
