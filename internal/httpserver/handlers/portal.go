package handlers

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/portal"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/oauth2x"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

// PortalHandlers serves the built-in forward-auth portal that protects
// customer routes. It runs ON the protected host (reached through Caddy's
// forward_auth / passthrough at /hpg-portal/*), NOT on the panel domain, so
// the portal session cookie is set on the protected host and is naturally
// forwarded by Caddy on the verify subrequest. This sidesteps cross-domain
// cookie problems without any shared parent-domain assumption.
type PortalHandlers struct {
	DB       func() *sql.DB
	RDB      *redis.Client
	Logger   *slog.Logger
	Portal   *portal.Service
	Metrics  metricsLoginEmitter
	Secure   bool                  // cookie Secure flag, mirrors the panel auth cookie
	SameSite http.SameSite         // mirrors the panel auth cookie SameSite
	TTL      time.Duration         // portal session lifetime
	State    *installstate.Manager // for decrypting totp_secret_enc
	OAuth2X  *oauth2x.Service      // social login for the portal; nil disables buttons
	AppURL   string                // panel base URL, used to build OAuth callback URLs
	// Shares password failure counters and second-factor policy with the panel.
	Auth *AuthHandlers
}

// metricsLoginEmitter is the subset of obs.Metrics the portal touches; kept
// as an interface so wiring stays nil-safe and decoupled.
type metricsLoginEmitter interface {
	LoginEvent(result, via, mfa string)
}

const (
	portalCookie     = "hpg_portal"
	portalCSRFCookie = "hpg_portal_csrf"
	portalSessPrefix = auth.PortalSessionKeyPrefix
	portalLoginPath  = "/hpg-portal/login"
	portalMaxBackLen = 2048
	portalDefaultTTL = 12 * time.Hour
)

// portalSession is the Redis-stored record keyed by a random id in the cookie.
type portalSession struct {
	Host      string `json:"h"`
	LoginPath string `json:"p,omitempty"` // escaped path for sign-in after logout, without query data
	NamedID   int64  `json:"r,omitempty"` // additional route validated at sign-in
	UserID    int64  `json:"u"`
	Email     string `json:"e"`
	Username  string `json:"n"` // full_name, used for X-Forwarded-User
	// Epoch is users.auth_epoch at mint time; every verification re-reads it,
	// so disabling or re-scoping an account kills the portal session too.
	Epoch     int64     `json:"ep"`
	Binding   string    `json:"binding,omitempty"`
	Ver       int       `json:"v,omitempty"`
	CreatedAt time.Time `json:"c"`
	ExpiresAt time.Time `json:"x"`
}

// Version 2 requires the concrete host that issued the session.
const portalSessionVer = 2

// ParseSameSite maps the config string to http.SameSite, defaulting to Lax
// (same default the session manager uses) so the portal cookie matches.
func ParseSameSite(s string) http.SameSite {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "strict":
		return http.SameSiteStrictMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteLaxMode
	}
}

func (h *PortalHandlers) ttl() time.Duration {
	if h.TTL > 0 {
		return h.TTL
	}
	return portalDefaultTTL
}

// issuePortalCSRF mints a double-submit CSRF token, sets it as a portal-scoped
// cookie, and returns it for embedding as a hidden form field. The portal runs
// on the protected host (not the panel origin) and has no panel CSRF session,
// so its POST flows use double-submit: an attacker cannot read the victim's
// cookie to place its value in a forged form.
func (h *PortalHandlers) issuePortalCSRF(w http.ResponseWriter) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{
		Name: portalCSRFCookie, Value: tok, Path: "/hpg-portal",
		HttpOnly: true, Secure: h.Secure, SameSite: h.SameSite,
	})
	return tok
}

// verifyPortalCSRF checks the double-submit token: the csrf_token form field
// must match the portal CSRF cookie (constant-time). Fails closed on absence.
func (h *PortalHandlers) verifyPortalCSRF(r *http.Request) bool {
	c, err := r.Cookie(portalCSRFCookie)
	if err != nil || c.Value == "" {
		return false
	}
	got := r.FormValue("csrf_token")
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(c.Value)) == 1
}

// loadPortalSession returns the session bound to the request cookie, or nil.
// Fail closed: any decode / expiry / Redis problem returns nil (deny).
func (h *PortalHandlers) loadPortalSession(ctx context.Context, r *http.Request) *portalSession {
	c, err := r.Cookie(portalCookie)
	if err != nil || c.Value == "" || h.RDB == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	b, err := h.RDB.Get(ctx, portalSessPrefix+c.Value).Bytes()
	if err != nil {
		return nil
	}
	var s portalSession
	if json.Unmarshal(b, &s) != nil {
		return nil
	}
	if s.Ver != portalSessionVer || time.Now().After(s.ExpiresAt) {
		h.RDB.Del(ctx, portalSessPrefix+c.Value)
		return nil
	}
	if s.Host == "" || s.Host != portalRequestHost(r) {
		return nil
	}
	// The account behind the cookie is re-checked on every use: a "remember"
	// session otherwise outlives a disabled account by up to 30 days.
	if h.Portal == nil || h.DB == nil {
		return nil
	}
	ok, err := auth.SessionValid(ctx, h.DB(), s.UserID, s.Epoch, s.Binding)
	if err != nil {
		// Indeterminate (DB blip): deny, but do not destroy a session that may
		// still be valid once the database recovers.
		return nil
	}
	if !ok {
		h.RDB.Del(ctx, portalSessPrefix+c.Value)
		return nil
	}
	return &s
}

// Verify is the endpoint Caddy's forward_auth calls. It returns 2xx when the
// portal session is valid AND allowed for the requested host, otherwise 302 to
// the login page (browsers follow the redirect). Fail closed on every error.
func (h *PortalHandlers) Verify(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	host := portalRequestHost(r)
	db := h.DB()
	if db == nil || h.Portal == nil {
		h.denyVerify(w, r, host, 0)
		return
	}
	// Resource identity, not host identity: several routes can share a host
	// with different grants, and one of them may be public.
	path, ok := portalRequestPath(r)
	if !ok {
		// No trusted URI => the call did not come through the emitted gate.
		h.denyVerify(w, r, host, 0)
		return
	}
	routeID, protect, err := h.Portal.RouteForRequest(ctx, host, path)
	if err != nil || routeID == 0 {
		// Unknown, ambiguous, or unreadable: deny (fail closed).
		h.denyVerify(w, r, host, 0)
		return
	}
	var namedID int64
	var guarded []int64
	if protect {
		guarded = append(guarded, routeID)
	}
	// The gate also names the route it guards. Host+path can resolve to a
	// different one (a public route on another node, or one Caddy's matcher
	// never picked), so enforce the named route too. Never instead: a gate
	// emitted before the header existed passes a client-sent copy through, so
	// the header may only add a requirement. A named route that is gone or not
	// live cannot be checked, so it denies: a stale gate must not fall through
	// to a public sibling.
	if id, perr := strconv.ParseInt(r.Header.Get(caddyapi.PortalRouteHeader), 10, 64); perr == nil && id > 0 && id != routeID {
		named, nerr := h.Portal.RouteProtected(ctx, id, host)
		if nerr != nil {
			h.denyVerify(w, r, host, 0)
			return
		}
		if named {
			namedID = id
			guarded = append(guarded, id)
		}
	}
	if len(guarded) == 0 {
		// Portal disabled for this route: nothing to enforce, allow through.
		w.WriteHeader(http.StatusOK)
		return
	}
	sess := h.loadPortalSession(ctx, r)
	if sess == nil {
		h.denyVerify(w, r, host, namedID)
		return
	}
	for _, routeID := range guarded {
		allowed, aerr := h.Portal.IsAllowed(ctx, routeID, sess.UserID)
		if aerr != nil {
			// Query error => deny.
			h.denyVerify(w, r, host, namedID)
			return
		}
		if !allowed {
			audit.Write(ctx, db, h.Logger, r, audit.Entry{
				UserID: &sess.UserID, ActorType: audit.ActorUser, Action: "portal.access.deny",
				Entity: "route", EntityID: itoa64(routeID),
				Meta: map[string]any{"host": host, "email": sess.Email},
			})
			h.denyVerify(w, r, host, namedID)
			return
		}
	}
	// Allowed: surface identity headers so Caddy can forward them upstream.
	user := sess.Username
	if user == "" {
		user = sess.Email
	}
	w.Header().Set("X-Forwarded-User", user)
	w.Header().Set("X-Forwarded-Email", sess.Email)
	w.WriteHeader(http.StatusOK)
}

const portalGatePrefix = "hpg:portal:gate:"

type portalGate struct {
	Host, Back string
	RouteID    int64
}

// A browser-supplied route ID cannot establish that a public path passed a gate.
func (h *PortalHandlers) denyVerify(w http.ResponseWriter, r *http.Request, host string, namedID int64) {
	h.redirectToPortalGate(w, r, portalGate{host, portalOriginalURL(r), namedID}, http.StatusFound)
}

func (h *PortalHandlers) redirectToPortalGate(w http.ResponseWriter, r *http.Request, g portalGate, status int) {
	login := portalLoginURL(g.Back)
	if g.RouteID != 0 && h.RDB != nil {
		ticket := rand.Text()
		data, _ := json.Marshal(g)
		if err := h.RDB.Set(r.Context(), portalGatePrefix+ticket, data, 20*time.Minute).Err(); err != nil {
			http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
			return
		}
		login += "&gate=" + ticket
	}
	http.Redirect(w, r, login, status)
}

// portalOAuthProvider is the minimal provider info passed to the login template.
type portalOAuthProvider struct {
	Provider string // slug: "github", "google"
	Label    string // display name
}

// portalViewData is the login template payload.
type portalViewData struct {
	Error          string
	Back           string
	Host           string
	CSPNonce       string
	CSRFToken      string
	Gate           string
	OAuthProviders []portalOAuthProvider
}

// LoginPage renders the portal login form (served on the protected host).
func (h *PortalHandlers) LoginPage(w http.ResponseWriter, r *http.Request) {
	host := portalRequestHost(r)
	q := r.URL.Query()
	back := portalSafeBack(q.Get("back"), host)
	d := portalViewData{Back: back, Host: host, Error: portalOAuthErrors[q.Get("oauth_error")]}
	h.renderLogin(w, r, http.StatusOK, d)
}

// Tenant hosts cannot use the panel's domain-bound CAPTCHA key. At the
// shared threshold, slow verification and tighten only the email/IP bucket.
const portalStrictIPLimit = 3

func (h *PortalHandlers) checkPortalPassword(ctx context.Context, email, ip, hash, password string) (int, string) {
	slow := h.Auth.emailFailCount(ctx, email) >= loginFailMaxEmail
	limit := loginFailIPLimit
	if slow {
		limit = portalStrictIPLimit
	}
	if h.Auth.emailIPFailCount(ctx, email, ip) >= limit {
		return http.StatusTooManyRequests, "err.too_many"
	}
	return h.Auth.verifyLoginPassword(ctx, auth.PortalPasswords, email, ip, hash, password, slow)
}

// LoginSubmit validates credentials against the users table (reusing argon2),
// creates a portal session, and redirects back to the originally-requested URL
// (validated same-host) or "/".
func (h *PortalHandlers) LoginSubmit(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	if !parseLoginForm(w, r) {
		return
	}
	host := portalRequestHost(r)
	if !h.verifyPortalCSRF(r) {
		back := portalSafeBack(r.FormValue("back"), host)
		h.renderLogin(w, r, http.StatusForbidden, portalViewData{Error: i18n.T(lang, "portal.expired"), Back: back, Host: host})
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	password := r.FormValue("password")
	back := portalSafeBack(r.FormValue("back"), host)

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	db := h.DB()
	if db == nil || h.Auth == nil {
		h.renderLogin(w, r, http.StatusServiceUnavailable, portalViewData{Error: i18n.T(lang, "err.unavailable"), Back: back, Host: host})
		return
	}
	if email == "" || password == "" {
		h.renderLogin(w, r, http.StatusBadRequest, portalViewData{Error: i18n.T(lang, "login.required"), Back: back, Host: host})
		return
	}

	ip := security.ClientIP(r)
	identity := email
	var (
		userID      int64
		hash        string
		role        string
		isActive    bool
		fullName    sql.NullString
		totpEnabled bool
		smsEnabled  bool
		mailEnabled bool
		proofEpoch  int64 // read with the hash: the epoch this password proof belongs to
	)
	err := db.QueryRowContext(ctx,
		`SELECT id, email, password_hash, role, is_active, full_name, totp_enabled, sms_otp_enabled, email_otp_enabled, auth_epoch
		   FROM users WHERE email = ? LIMIT 1`, email).
		Scan(&userID, &identity, &hash, &role, &isActive, &fullName, &totpEnabled, &smsEnabled, &mailEnabled, &proofEpoch)
	unknown := errors.Is(err, sql.ErrNoRows)
	if err != nil && !unknown {
		h.renderLogin(w, r, http.StatusInternalServerError, portalViewData{Error: i18n.T(lang, "err.server"), Back: back, Host: host})
		return
	}
	// An accent-insensitive database match must behave like a missing row.
	if strings.ToLower(identity) != email {
		unknown, identity, hash = true, email, ""
	}
	status, msgKey := h.checkPortalPassword(ctx, identity, ip, hash, password)
	if status == 0 && !isActive {
		h.Auth.recordFail(ctx, identity, ip)
		status, msgKey = http.StatusUnauthorized, "err.bad_login"
	}
	if status != 0 {
		if status == http.StatusUnauthorized {
			uid, reason := &userID, "bad_credentials"
			if unknown {
				uid, reason = nil, "unknown_email"
			}
			h.auditPortalLogin(ctx, r, uid, "portal.login.fail", email, host, reason)
		}
		h.renderLogin(w, r, status, portalViewData{Error: i18n.T(lang, msgKey), Back: back, Host: host})
		return
	}
	email = identity
	if allowed, err := portalPasswordAllowed(ctx, db, role, h.OAuth2X); err != nil {
		h.renderLogin(w, r, http.StatusServiceUnavailable, portalViewData{Error: i18n.T(lang, "err.unavailable"), Back: back, Host: host})
		return
	} else if !allowed {
		h.auditPortalLogin(ctx, r, &userID, "portal.login.fail", email, host, "password_login_disabled")
		h.renderLogin(w, r, http.StatusForbidden, portalViewData{Error: i18n.T(lang, "login.sso"), Back: back, Host: host})
		return
	}

	gate := r.FormValue("gate")
	target, expired := h.authorizePortalLogin(ctx, host, back, gate, userID)
	if expired {
		restartPortalVerification(w, r, back)
		return
	}
	if target == nil {
		h.auditPortalLogin(ctx, r, &userID, "portal.access.deny", email, host, "not_member")
		h.renderLogin(w, r, http.StatusForbidden, portalViewData{Error: i18n.T(lang, "portal.denied"), Back: back, Host: host})
		return
	}

	if h.RDB == nil {
		h.renderLogin(w, r, http.StatusServiceUnavailable, portalViewData{Error: i18n.T(lang, "err.unavailable"), Back: back, Host: host})
		return
	}
	rememberMe := r.FormValue("remember_me") == "1"

	// Any enrolled factor gates the session, same rule as the panel login.
	if totpEnabled || smsEnabled || mailEnabled {
		if err := h.startPortal2FA(ctx, w, r, userID, proofEpoch, email, fullName.String, back, host, gate, rememberMe); err != nil {
			h.renderLogin(w, r, http.StatusInternalServerError, portalViewData{Error: i18n.T(lang, "login.challenge"), Back: back, Host: host})
			return
		}
		h.Auth.clearFails(ctx, email, ip)
		redirectPortal2FA(w, r, back, gate, "")
		return
	}

	h.Auth.clearFails(ctx, email, ip)
	if err := h.createPortalSession(ctx, w, *target, userID, proofEpoch, email, fullName.String, rememberMe); err != nil {
		h.renderLogin(w, r, http.StatusInternalServerError, portalViewData{Error: i18n.T(lang, "login.session"), Back: back, Host: host})
		return
	}
	h.auditPortalLogin(ctx, r, &userID, "portal.login.success", email, host, "")
	if h.Metrics != nil {
		h.Metrics.LoginEvent("success", "portal", "none")
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// ---- TOTP 2FA challenge step --------------------------------------------

const (
	portal2FACookie   = "hpg_portal_2fa"
	portal2FARedisPfx = "hpg:portal:2fa:"
	portal2FATTR      = 5 * time.Minute
)

const portal2FAMaxAttempts = 3

type portal2FAState struct {
	UserID     int64  `json:"u"`
	Epoch      int64  `json:"ep"` // auth_epoch of the password proof; a revocation since voids it
	Email      string `json:"e"`
	Username   string `json:"n"`
	Back       string `json:"b"`
	Host       string `json:"h"`
	Gate       string `json:"gate,omitempty"`
	RememberMe bool   `json:"r"`
	Attempts   int    `json:"a,omitempty"`
	ExpiresAt  int64  `json:"x,omitempty"` // unix seconds; do not extend TTL on bad code
	// OTPMethod/OTPTicket bind a sent sms|email code to this challenge.
	OTPMethod string `json:"om,omitempty"`
	OTPTicket string `json:"ot,omitempty"`
}

func (h *PortalHandlers) startPortal2FA(ctx context.Context, w http.ResponseWriter, r *http.Request,
	userID, proofEpoch int64, email, username, back, host, gate string, rememberMe bool) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	nonce := base64.RawURLEncoding.EncodeToString(raw)
	st := portal2FAState{
		UserID: userID, Epoch: proofEpoch, Email: email, Username: username, Back: back, Host: host, Gate: gate, RememberMe: rememberMe,
		ExpiresAt: time.Now().Add(portal2FATTR).Unix(),
	}
	b, _ := json.Marshal(st)
	if err := h.RDB.Set(ctx, portal2FARedisPfx+nonce, b, portal2FATTR).Err(); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: portal2FACookie, Value: nonce, Path: "/hpg-portal",
		HttpOnly: true, Secure: h.Secure, SameSite: h.SameSite,
	})
	return nil
}

type portal2FAViewData struct {
	CSPNonce    string
	Host        string
	Back        string
	Gate        string
	Error       string
	CSRFToken   string
	Method      string // factor this form verifies
	HasTOTP     bool
	HasSMS      bool
	HasEmail    bool
	HasRecovery bool
	Sent        bool // an sms|email code is out for Method
}

// loadPortal2FA reads the pending challenge without consuming it.
func (h *PortalHandlers) loadPortal2FA(ctx context.Context, r *http.Request) (string, *portal2FAState) {
	c, err := r.Cookie(portal2FACookie)
	if err != nil || c.Value == "" || h.RDB == nil {
		return "", nil
	}
	raw, err := h.RDB.Get(ctx, portal2FARedisPfx+c.Value).Bytes()
	if err != nil {
		return "", nil
	}
	var st portal2FAState
	if json.Unmarshal(raw, &st) != nil || st.Host == "" || st.Host != portalRequestHost(r) {
		return "", nil
	}
	return c.Value, &st
}

// The browser carries a fallback for when the Redis challenge has expired.
// Only the challenge itself supplies the destination for a successful login.
func redirectPortal2FA(w http.ResponseWriter, r *http.Request, back, gate, method string) {
	const path = "/hpg-portal/2fa"
	q := url.Values{}
	if back != "/" {
		q.Set("back", back)
	}
	if gate != "" {
		q.Set("gate", gate)
	}
	switch method {
	case "sms":
		q.Set("m", "sms")
	case "email":
		q.Set("m", "email")
	}
	if len(q) == 0 {
		http.Redirect(w, r, path, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, path+"?"+q.Encode(), http.StatusSeeOther)
}

// Only Caddy can re-establish which named route guards the original URL.
// The browser's fallback is a redirect destination, never a grant.
func restartPortalVerification(w http.ResponseWriter, _ *http.Request, back string) {
	target := portalBackURL(back)
	// Fix the leading slash and preserve the rest of the validated path exactly.
	// http.Redirect would clean interior slashes before Caddy rechecks the route.
	location := "/" + strings.TrimLeft(target.EscapedPath(), "/")
	if target.RawQuery != "" {
		location += "?" + target.RawQuery
	}
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusSeeOther)
}

func (h *PortalHandlers) portalRetryBack(r *http.Request) (string, bool) {
	host := portalRequestHost(r)
	back := portalSafeBack(r.FormValue("back"), host)
	gate := r.FormValue("gate")
	if back == "/" && gate == "" {
		return back, false
	}
	routes, expired := h.portalLoginRoutes(r.Context(), host, back, gate)
	if routes == nil && !expired {
		return "/", false
	}
	return back, expired
}

func (h *PortalHandlers) retryPortalLogin(w http.ResponseWriter, r *http.Request) {
	back, expired := h.portalRetryBack(r)
	if expired {
		restartPortalVerification(w, r, back)
		return
	}
	redirectPortalLogin(w, r, back, r.FormValue("gate"))
}

func redirectPortalLogin(w http.ResponseWriter, r *http.Request, back, gate string) {
	q := url.Values{}
	q.Set("back", back)
	if gate != "" {
		q.Set("gate", gate)
	}
	http.Redirect(w, r, portalLoginPath+"?"+q.Encode(), http.StatusSeeOther)
}

// portal2FAView fills the enrolled-factor picker for the challenge, selecting want
// when it is enrolled and otherwise the panel's default factor.
func (h *PortalHandlers) portal2FAView(ctx context.Context, st *portal2FAState, want string) portal2FAViewData {
	d := portal2FAViewData{Host: st.Host, Back: st.Back, Gate: st.Gate}
	if h.Auth == nil {
		return d
	}
	var def string
	d.HasTOTP, d.HasSMS, d.HasEmail, d.HasRecovery, def = h.Auth.twoFAOptions(ctx, st.UserID)
	d.Method = def
	switch want {
	case "totp", "sms", "email":
		if twoFAMethodEnrolled(want, d.HasTOTP, d.HasSMS, d.HasEmail) {
			d.Method = want
		}
	case "recovery":
		if d.HasRecovery {
			d.Method = want
		}
	}
	return d
}

func (h *PortalHandlers) Portal2FAPage(w http.ResponseWriter, r *http.Request) {
	_, st := h.loadPortal2FA(r.Context(), r)
	if st == nil {
		h.retryPortalLogin(w, r)
		return
	}
	d := h.portal2FAView(r.Context(), st, r.URL.Query().Get("m"))
	d.Sent = st.OTPTicket != "" && st.OTPMethod == d.Method
	h.render2FA(w, r, http.StatusOK, d)
}

// Portal2FASend delivers an sms|email code for the pending challenge and binds
// its ticket to the challenge record, so only this challenge can redeem it.
func (h *PortalHandlers) Portal2FASend(w http.ResponseWriter, r *http.Request) {
	if !middleware.ParseAuthForm(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	nonce, st := h.loadPortal2FA(ctx, r)
	if st == nil {
		h.retryPortalLogin(w, r)
		return
	}
	if h.portalGateExpired(ctx, st.Gate) {
		h.clearPortal2FACookie(w)
		restartPortalVerification(w, r, st.Back)
		return
	}
	method := r.FormValue("method")
	d := h.portal2FAView(ctx, st, method)
	if !h.verifyPortalCSRF(r) {
		d.Error = "Session expired. Please try again."
		h.render2FA(w, r, http.StatusForbidden, d)
		return
	}
	if h.Auth == nil || d.Method != method || (method != "sms" && method != "email") {
		d.Error = "That method is not enabled for this account."
		h.render2FA(w, r, http.StatusBadRequest, d)
		return
	}
	ticket, err := h.Auth.sendLoginOTP(ctx, r, st.UserID, method)
	if err != nil {
		d.Error = "Could not send a code. Try again later."
		var se *otpSendError
		if errors.As(err, &se) && se.status == http.StatusTooManyRequests {
			d.Error = "Please wait before requesting another code."
		}
		h.render2FA(w, r, http.StatusOK, d)
		return
	}
	// Delivery can outlast the challenge. Re-write with its absolute expiry and
	// only while it still exists: SET KEEPTTL on a lapsed key recreates it
	// with no TTL at all.
	remaining := time.Until(time.Unix(st.ExpiresAt, 0))
	if remaining <= 0 {
		h.clearPortal2FACookie(w)
		redirectPortalLogin(w, r, st.Back, st.Gate)
		return
	}
	st.OTPMethod, st.OTPTicket = method, ticket
	b, _ := json.Marshal(st)
	kept, err := h.RDB.SetXX(ctx, portal2FARedisPfx+nonce, b, remaining).Result()
	if err == nil && !kept {
		h.clearPortal2FACookie(w)
		redirectPortalLogin(w, r, st.Back, st.Gate)
		return
	}
	if err != nil {
		d.Error = "Could not send a code. Try again later."
		h.render2FA(w, r, http.StatusInternalServerError, d)
		return
	}
	redirectPortal2FA(w, r, st.Back, st.Gate, method)
}

// verifyPortal2FA runs after checking enrolment and reserving an attempt.
// An empty factor with no error means the submitted code was wrong.
func (h *PortalHandlers) verifyPortal2FA(ctx context.Context, db *sql.DB, st *portal2FAState, method, code, ip string) (string, error) {
	switch method {
	case "totp":
		secret, ok, needsUpgrade := readTOTPSecret(ctx, db, h.State, st.UserID)
		if !ok {
			return "", auth.ErrPasswordThrottled
		}
		if ctr, err := auth.MatchTOTP(secret, code, time.Now()); err == nil && h.Auth.markTOTPConsumed(ctx, st.UserID, ctr) {
			if needsUpgrade {
				upgradeTOTPSecret(ctx, db, h.State, st.UserID, secret)
			}
			return "totp", nil
		}
		fallthrough
	case "recovery":
		err := tryRecoveryCode(ctx, auth.PortalPasswords, ip, db, st.UserID, code)
		if err == nil {
			return "recovery", nil
		}
		if !errors.Is(err, auth.ErrPasswordMismatch) {
			return "", err
		}
	case "sms":
		uid, err := auth.VerifySMSOTP(ctx, h.RDB, st.OTPTicket, strings.ReplaceAll(code, "-", ""))
		if err == nil && uid == st.UserID {
			return "sms", nil
		}
	case "email":
		uid, err := auth.VerifyEmailOTP(ctx, h.RDB, st.OTPTicket, code)
		if err == nil && uid == st.UserID {
			return "email", nil
		}
	}
	return "", nil
}

func (h *PortalHandlers) Portal2FASubmit(w http.ResponseWriter, r *http.Request) {
	if !middleware.ParseAuthForm(w, r) {
		return
	}
	host := portalRequestHost(r)
	if !h.verifyPortalCSRF(r) {
		d := portal2FAViewData{Host: host, Error: "Session expired. Please try again."}
		if _, st := h.loadPortal2FA(r.Context(), r); st != nil {
			d.Back, d.Gate = st.Back, st.Gate
		} else {
			d.Back, _ = h.portalRetryBack(r)
			d.Gate = r.FormValue("gate")
		}
		h.render2FA(w, r, http.StatusForbidden, d)
		return
	}

	c, err := r.Cookie(portal2FACookie)
	if err != nil || c.Value == "" || h.Auth == nil || h.RDB == nil {
		h.retryPortalLogin(w, r)
		return
	}
	nonce := c.Value

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()

	raw, err := h.RDB.GetDel(ctx, portal2FARedisPfx+nonce).Bytes()
	var st portal2FAState
	if err != nil || json.Unmarshal(raw, &st) != nil || st.Host == "" || st.Host != host {
		h.clearPortal2FACookie(w)
		h.retryPortalLogin(w, r)
		return
	}
	target, expired := h.authorizePortalLogin(ctx, host, st.Back, st.Gate, st.UserID)
	if expired {
		h.clearPortal2FACookie(w)
		restartPortalVerification(w, r, st.Back)
		return
	}
	// A challenge that outlived its Redis TTL must still expire at ExpiresAt.
	if target == nil || !time.Now().Before(time.Unix(st.ExpiresAt, 0)) {
		h.clearPortal2FACookie(w)
		redirectPortalLogin(w, r, st.Back, st.Gate)
		return
	}

	code := strings.TrimSpace(r.FormValue("code"))
	method := strings.TrimSpace(r.FormValue("method"))
	db := h.DB()
	if db == nil {
		h.render2FA(w, r, http.StatusServiceUnavailable, portal2FAViewData{Host: host, Back: st.Back, Gate: st.Gate, Error: "Service unavailable."})
		return
	}
	if st.Attempts >= portal2FAMaxAttempts {
		h.clearPortal2FACookie(w)
		redirectPortalLogin(w, r, st.Back, st.Gate)
		return
	}
	d := h.portal2FAView(ctx, &st, method)
	d.Sent = st.OTPTicket != "" && st.OTPMethod == d.Method
	if method == "" {
		method = d.Method
	}
	if code == "" || method == "" || method != d.Method || ((method == "sms" || method == "email") && !d.Sent) {
		d.Error = "Select an enabled method and enter a code."
		h.retryPortal2FA(w, r, nonce, st, d, http.StatusBadRequest)
		return
	}

	// Per-user lock shared with the panel: a fresh password login must not
	// reset the guessing budget.
	var refundID string
	if method == "recovery" || method == "totp" {
		refundID = rand.Text()
	}
	allowed, last := h.Auth.reserve2FA(ctx, st.UserID, "", refundID)
	if !allowed {
		h.clearPortal2FACookie(w)
		redirectPortalLogin(w, r, st.Back, st.Gate)
		return
	}

	mfa, err := h.verifyPortal2FA(ctx, db, &st, method, code, security.ClientIP(r))
	if err != nil {
		h.Auth.refund2FA(st.UserID, "", refundID)
		d.Error = "Verification is busy. Please try again."
		h.retryPortal2FA(w, r, nonce, st, d, http.StatusTooManyRequests)
		return
	}
	if mfa == "" {
		st.Attempts++
		h.auditPortalLogin(ctx, r, &st.UserID, "portal.2fa.fail", st.Email, st.Host, "bad_code")
		if h.Metrics != nil {
			h.Metrics.LoginEvent("fail", "portal", method)
		}
		if last || st.Attempts >= portal2FAMaxAttempts {
			// Consumed by GetDel above; do not re-mint. Force re-login.
			h.clearPortal2FACookie(w)
			redirectPortalLogin(w, r, st.Back, st.Gate)
			return
		}
		d.Error = "Invalid code. Try again."
		h.retryPortal2FA(w, r, nonce, st, d, http.StatusUnauthorized)
		return
	}

	h.Auth.clear2FAFails(ctx, st.UserID)
	h.clearPortal2FACookie(w)
	if err := h.createPortalSession(ctx, w, *target, st.UserID, st.Epoch, st.Email, st.Username, st.RememberMe); errors.Is(err, errPortalProofStale) {
		redirectPortalLogin(w, r, st.Back, st.Gate)
		return
	} else if err != nil {
		h.render2FA(w, r, http.StatusInternalServerError, portal2FAViewData{Host: host, Back: st.Back, Gate: st.Gate, Error: "Could not create session."})
		return
	}
	h.auditPortalLogin(ctx, r, &st.UserID, "portal.login.success", st.Email, st.Host, "")
	if h.Metrics != nil {
		h.Metrics.LoginEvent("success", "portal", mfa)
	}
	http.Redirect(w, r, st.Back, http.StatusSeeOther)
}

// Restore a GETDEL challenge even if verification exhausted the handler
// deadline. The original absolute expiry still bounds every retry.
func (h *PortalHandlers) retryPortal2FA(w http.ResponseWriter, r *http.Request, nonce string, st portal2FAState, d portal2FAViewData, status int) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	remaining := time.Until(time.Unix(st.ExpiresAt, 0))
	b, err := json.Marshal(st)
	if err != nil || remaining <= 0 || h.RDB.Set(ctx, portal2FARedisPfx+nonce, b, remaining).Err() != nil {
		h.clearPortal2FACookie(w)
		redirectPortalLogin(w, r, st.Back, st.Gate)
		return
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure and SameSite follow the deployment settings
		Name: portal2FACookie, Value: nonce, Path: "/hpg-portal",
		HttpOnly: true, Secure: h.Secure, SameSite: h.SameSite,
	})
	h.render2FA(w, r, status, d)
}

func (h *PortalHandlers) clearPortal2FACookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: portal2FACookie, Value: "", Path: "/hpg-portal",
		HttpOnly: true, Secure: h.Secure, SameSite: h.SameSite, MaxAge: -1,
	})
}

func (h *PortalHandlers) render2FA(w http.ResponseWriter, r *http.Request, status int, d portal2FAViewData) {
	if h.portalGateExpired(r.Context(), d.Gate) {
		h.clearPortal2FACookie(w)
		restartPortalVerification(w, r, d.Back)
		return
	}
	d.CSPNonce = middleware.CSPNonce(r.Context())
	d.CSRFToken = h.issuePortalCSRF(w)
	var buf bytes.Buffer
	if err := portal2FATmpl.Execute(&buf, d); err != nil {
		http.Error(w, "render failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

var portal2FATmpl = template.Must(template.New("portal_2fa").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Two-factor authentication</title>
<style nonce="{{.CSPNonce}}">
 body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f1f5f9;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}
 .card{background:#fff;border-radius:16px;box-shadow:0 10px 30px rgba(0,0,0,.08);padding:28px;width:340px}
 h1{font-size:18px;margin:0 0 4px}
 p.sub{color:#64748b;font-size:13px;margin:0 0 18px}
 label{display:block;font-size:12px;color:#334155;margin:12px 0 4px}
 input[type=text]{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:10px;font-size:18px;letter-spacing:.15em;text-align:center}
 button{margin-top:16px;width:100%;padding:10px;border:0;border-radius:10px;background:#4f46e5;color:#fff;font-size:14px;cursor:pointer}
 .err{background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;border-radius:10px;padding:8px 10px;font-size:13px;margin-bottom:8px}
 a{display:block;margin-top:14px;font-size:13px;color:#64748b;text-align:center;text-decoration:none}
 button.alt{background:#fff;color:#4f46e5;border:1px solid #c7d2fe}
 .alts a{margin-top:8px}
</style></head><body>
<div class="card">
 <h1>Two-factor authentication</h1>
 <p class="sub">{{.Host}}</p>
 {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
 {{if or (eq .Method "sms") (eq .Method "email")}}
 <form method="POST" action="/hpg-portal/2fa/send">
  <input type="hidden" name="back" value="{{.Back}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  {{if .Gate}}<input type="hidden" name="gate" value="{{.Gate}}">{{end}}
  <input type="hidden" name="method" value="{{.Method}}">
  <button type="submit" class="alt">{{if .Sent}}Resend code{{else}}Send code by {{if eq .Method "sms"}}SMS{{else}}email{{end}}{{end}}</button>
 </form>
 {{end}}
 {{if .Method}}
 <form method="POST" action="/hpg-portal/2fa">
  <input type="hidden" name="back" value="{{.Back}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  {{if .Gate}}<input type="hidden" name="gate" value="{{.Gate}}">{{end}}
  <input type="hidden" name="method" value="{{.Method}}">
  <label for="code">{{if eq .Method "totp"}}Authenticator code{{else if eq .Method "recovery"}}Recovery code{{else}}Code we sent you{{end}}</label>
  <input id="code" name="code" type="text" autocomplete="one-time-code" autofocus required maxlength="32">
  <button type="submit">Verify</button>
 </form>
 {{end}}
 <div class="alts">
  {{if and .HasTOTP (ne .Method "totp")}}<a href="/hpg-portal/2fa?m=totp&amp;back={{.Back}}{{if .Gate}}&amp;gate={{.Gate}}{{end}}">Use authenticator app</a>{{end}}
  {{if and .HasSMS (ne .Method "sms")}}<a href="/hpg-portal/2fa?m=sms&amp;back={{.Back}}{{if .Gate}}&amp;gate={{.Gate}}{{end}}">Use SMS</a>{{end}}
  {{if and .HasEmail (ne .Method "email")}}<a href="/hpg-portal/2fa?m=email&amp;back={{.Back}}{{if .Gate}}&amp;gate={{.Gate}}{{end}}">Use email</a>{{end}}
  {{if and .HasRecovery (ne .Method "recovery")}}<a href="/hpg-portal/2fa?m=recovery&amp;back={{.Back}}{{if .Gate}}&amp;gate={{.Gate}}{{end}}">Use a recovery code</a>{{end}}
 </div>
 <a href="/hpg-portal/login?back={{.Back}}{{if .Gate}}&amp;gate={{.Gate}}{{end}}">Back to sign in</a>
</div>
</body></html>`))

// portalLogoutViewData is the logout confirmation page payload.
type portalLogoutViewData struct {
	Host      string
	CSPNonce  string
	CSRFToken string
}

// LogoutConfirm renders a GET confirmation page. HPG-SEC-007: logout is a
// state change, so GET must never perform it - this page only asks; the
// form it renders POSTs to Logout.
func (h *PortalHandlers) LogoutConfirm(w http.ResponseWriter, r *http.Request) {
	d := portalLogoutViewData{Host: portalRequestHost(r), CSPNonce: middleware.CSPNonce(r.Context())}
	d.CSRFToken = h.issuePortalCSRF(w)
	var buf bytes.Buffer
	if err := portalLogoutTmpl.Execute(&buf, d); err != nil {
		http.Error(w, "render failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

// Logout destroys the portal session. POST-only (HPG-SEC-007): a GET here
// used to log the caller out too, so a third-party page could force a logout
// with a plain image tag or link (the public portal has no panel session and
// bypasses the panel's CSRF middleware). The double-submit token below is the
// same mechanism LoginSubmit/Portal2FASubmit already use.
func (h *PortalHandlers) Logout(w http.ResponseWriter, r *http.Request) {
	if !middleware.ParseAuthForm(w, r) {
		return
	}
	if !h.verifyPortalCSRF(r) {
		h.LogoutConfirm(w, r)
		return
	}
	host := portalRequestHost(r)
	target := portalGate{Host: host, Back: "/"}
	if c, err := r.Cookie(portalCookie); err == nil && c.Value != "" && h.RDB != nil {
		raw, err := h.RDB.GetDel(r.Context(), portalSessPrefix+c.Value).Bytes()
		var s portalSession
		if err == nil && json.Unmarshal(raw, &s) == nil && s.Ver == portalSessionVer &&
			s.Host == host && host != "" && time.Now().Before(s.ExpiresAt) {
			// A session can outlive its gate. Recheck both routes before issuing
			// a fresh ticket bound to the saved path, even for a public root.
			saved := portalGate{host, portalSafeBack(s.LoginPath, host), s.NamedID}
			if saved.Back == s.LoginPath && h.portalProtectedRoutes(r.Context(), saved) != nil {
				target = saved
			}
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: portalCookie, Value: "", Path: "/", HttpOnly: true,
		Secure: h.Secure, SameSite: h.SameSite, MaxAge: -1,
	})
	h.redirectToPortalGate(w, r, target, http.StatusSeeOther)
}

// portalLogoutTmpl mirrors portalLoginTmpl's minimal self-contained style.
var portalLogoutTmpl = template.Must(template.New("portal_logout").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign out</title>
<style nonce="{{.CSPNonce}}">
 body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f1f5f9;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}
 .card{background:#fff;border-radius:16px;box-shadow:0 10px 30px rgba(0,0,0,.08);padding:28px;width:340px;text-align:center}
 h1{font-size:18px;margin:0 0 4px}
 p.sub{color:#64748b;font-size:13px;margin:0 0 18px}
 button{width:100%;padding:10px;border:0;border-radius:10px;background:#4f46e5;color:#fff;font-size:14px;cursor:pointer}
</style></head><body>
<div class="card">
 <h1>Sign out</h1>
 <p class="sub">{{.Host}}</p>
 <form method="POST" action="/hpg-portal/logout">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <button type="submit">Sign out</button>
 </form>
</div>
</body></html>`))

// errPortalProofStale: the account's auth_epoch moved since the login proof.
var errPortalProofStale = errors.New("portal: login proof revoked")

type portalRouteSet struct {
	target portalGate
	ids    []int64
}

// Forms can be rendered before authorization, including after a failed POST.
func (h *PortalHandlers) portalGateExpired(ctx context.Context, gate string) bool {
	if gate == "" || h.RDB == nil {
		return false
	}
	n, err := h.RDB.Exists(ctx, portalGatePrefix+gate).Result()
	return err == nil && n == 0
}

// Only a missing ticket needs fresh verification. A mismatched ticket,
// unavailable store or revoked route still denies access.
func (h *PortalHandlers) portalLoginRoutes(ctx context.Context, host, back, gate string) (routes *portalRouteSet, expired bool) {
	if gate == "" {
		return h.portalProtectedRoutes(ctx, portalGate{Host: host, Back: back}), false
	}
	if h.RDB == nil {
		return nil, false
	}
	data, err := h.RDB.Get(ctx, portalGatePrefix+gate).Bytes()
	if err != nil {
		return nil, errors.Is(err, redis.Nil)
	}
	var g portalGate
	if json.Unmarshal(data, &g) != nil || g.Host != host || g.Back != back || g.RouteID <= 0 {
		return nil, false
	}
	return h.portalProtectedRoutes(ctx, g), false
}

func (h *PortalHandlers) portalProtectedRoutes(ctx context.Context, g portalGate) *portalRouteSet {
	if h.Portal == nil {
		return nil
	}
	// Match the decoded path used by Verify, keeping the gate and redirects escaped.
	path, err := url.PathUnescape(portalPathOf(g.Back))
	if err != nil {
		return nil
	}
	id, protected, err := h.Portal.RouteForRequest(ctx, g.Host, path)
	if err != nil || id <= 0 {
		return nil
	}
	var routes []int64
	if protected {
		routes = append(routes, id)
	}
	if g.RouteID != 0 {
		if live, err := h.Portal.RouteProtected(ctx, g.RouteID, g.Host); err != nil || !live {
			return nil
		}
		if g.RouteID != id {
			routes = append(routes, g.RouteID)
		}
	}
	if len(routes) == 0 {
		return nil
	}
	return &portalRouteSet{target: g, ids: routes}
}

func (h *PortalHandlers) authorizePortalLogin(ctx context.Context, host, back, gate string, userID int64) (target *portalGate, expired bool) {
	routes, expired := h.portalLoginRoutes(ctx, host, back, gate)
	if routes == nil {
		return nil, expired
	}
	for _, id := range routes.ids {
		if allowed, err := h.Portal.IsAllowed(ctx, id, userID); err != nil || !allowed {
			return nil, false
		}
	}
	return &routes.target, false
}

// createPortalSession mints a session for a login proof taken at proofEpoch.
// The session is stamped with that epoch, not a fresh read, so a revocation
// after the proof (password reset, suspension) also voids the new session.
func (h *PortalHandlers) createPortalSession(ctx context.Context, w http.ResponseWriter, target portalGate, userID, proofEpoch int64, email, username string, rememberMe bool) error {
	if target.Host == "" || h.RDB == nil {
		return errors.New("portal session unavailable")
	}
	idb := make([]byte, 32)
	if _, err := rand.Read(idb); err != nil {
		return err
	}
	id := base64.RawURLEncoding.EncodeToString(idb)
	// An unreadable epoch must not mint a session that can never be revoked.
	epoch, err := auth.UserEpoch(ctx, h.DB(), userID)
	if err != nil {
		return err
	}
	if epoch != proofEpoch {
		return errPortalProofStale
	}
	binding, err := auth.SessionBinding(ctx, h.DB(), userID, proofEpoch, email)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	ttl := h.ttl()
	if rememberMe {
		ttl = 30 * 24 * time.Hour
	}
	s := portalSession{
		Host: target.Host, LoginPath: portalPathOf(target.Back), NamedID: target.RouteID,
		UserID: userID, Email: email, Username: username,
		Epoch: proofEpoch, Binding: binding, Ver: portalSessionVer,
		CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	b, _ := json.Marshal(s)
	if err := h.RDB.Set(ctx, portalSessPrefix+id, b, ttl).Err(); err != nil {
		return err
	}
	cookie := &http.Cookie{
		Name: portalCookie, Value: id, Path: "/", HttpOnly: true,
		Secure: h.Secure, SameSite: h.SameSite,
	}
	if rememberMe {
		// Persist cookie for 30 days; session-only (no MaxAge) otherwise.
		cookie.MaxAge = int(ttl.Seconds())
		cookie.Expires = s.ExpiresAt
	}
	http.SetCookie(w, cookie)
	return nil
}

func (h *PortalHandlers) auditPortalLogin(ctx context.Context, r *http.Request, userID *int64, action, email, host, reason string) {
	db := h.DB()
	if db == nil {
		return
	}
	meta := map[string]any{"host": host, "email": maskEmail(email)}
	if reason != "" {
		meta["reason"] = reason
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: userID, ActorType: audit.ActorUser, Action: action,
		Entity: "auth", EntityID: maskEmail(email), Meta: meta,
	})
}

// ---- helpers ------------------------------------------------------------

// portalRequestHost returns the protected host. Caddy preserves the original
// Host on the verify/passthrough subrequest; X-Forwarded-Host is the explicit
// signal on the verify call. Strip any port.
func portalRequestHost(r *http.Request) string {
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return strings.ToLower(strings.TrimSpace(host))
}

// portalRequestPath returns the path of the originally-requested URL, and
// whether it is usable as a resource identity. The gate config the panel emits
// SETs X-Forwarded-Uri (overriding whatever the client sent), so this - never a
// route id the browser hands us - is what the policy lookup is bound to.
// Fails closed: absent or non-absolute means "no identity".
func portalRequestPath(r *http.Request) (string, bool) {
	raw := r.Header.Get("X-Forwarded-Uri")
	if !strings.HasPrefix(raw, "/") {
		return "", false
	}
	u, err := url.Parse(raw)
	// A protocol-relative "//host/path" parses with a Host: that is a different
	// origin's path, never this route's.
	if err != nil || u.Host != "" || u.Scheme != "" || !strings.HasPrefix(u.Path, "/") {
		return "", false
	}
	return u.Path, true
}

// portalPathOf strips the query without decoding escaped path delimiters.
func portalPathOf(back string) string {
	path, _, _ := strings.Cut(back, "?")
	return path
}

// portalOriginalURL reconstructs the user's originally-requested URL from the
// forward_auth X-Forwarded-Uri header so login can redirect them back. Only a
// same-origin path survives (portalSafeBack); anything else becomes "/".
func portalOriginalURL(r *http.Request) string {
	return portalSafeBack(r.Header.Get("X-Forwarded-Uri"), "")
}

// portalLoginURL is the host-relative login URL. Relative, so the browser
// resolves it against the protected origin it is on; the client-supplied
// X-Forwarded-Host never ends up in the Location header.
func portalLoginURL(back string) string {
	return portalLoginPath + "?back=" + url.QueryEscape(back)
}

// portalHostURL is an absolute URL for path on the protected host.
func portalHostURL(host, path string, secure bool) string {
	scheme := "https"
	if !secure {
		scheme = "http"
	}
	return scheme + "://" + host + path
}

// portalSafeBack validates the post-login redirect target. Open-redirect
// protection: only a same-host absolute path is accepted; anything with a
// scheme, host, backslash, or protocol-relative form is rejected to "/". This
// is the load-bearing security check for the login handshake.
func portalSafeBack(raw, host string) string {
	target := portalBackURL(raw)
	return target.RequestURI()
}

// Build a fresh URL containing only the fields needed for an origin-form request.
func portalBackURL(raw string) url.URL {
	root := url.URL{Path: "/"}
	raw = strings.TrimSpace(raw)
	if len(raw) > portalMaxBackLen {
		// A long query must not turn a protected path into a public root.
		// Drop the entire query and validate the remaining path as usual.
		raw = portalPathOf(raw)
	}
	if raw == "" || len(raw) > portalMaxBackLen {
		return root
	}
	// Reject protocol-relative ("//evil") and backslash tricks outright.
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.Contains(raw, "\\") {
		return root
	}
	u, err := url.Parse(raw)
	if err != nil {
		return root
	}
	// Must be a path-only reference: no scheme, no host (same-origin only).
	if u.IsAbs() || u.Host != "" || u.Scheme != "" {
		return root
	}
	// u.Path is decoded: "/%2F/evil.com" becomes "//evil.com", which browsers
	// follow cross-origin, so re-check the decoded form.
	if !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") || strings.Contains(u.Path, "\\") {
		return root
	}
	// Browsers can drop tab/CR/LF from a Location. Reject decoded controls.
	if strings.ContainsFunc(u.Path, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		return root
	}
	// Every login stage validates the same escaped path. Decoding it here
	// would turn %25 into a bare percent and %3F into a query delimiter.
	pathLen := len(u.EscapedPath())
	if pathLen > portalMaxBackLen {
		return root
	}
	target := url.URL{Path: u.Path, RawPath: u.RawPath}
	if pathLen+1+len(u.RawQuery) <= portalMaxBackLen {
		target.RawQuery = u.RawQuery
	}
	return target
}

// The portal has no OIDC flow, so disabling passwords requires a usable alternative.
func portalPasswordAllowed(ctx context.Context, db *sql.DB, role string, social *oauth2x.Service) (bool, error) {
	if allowed, err := passwordLoginAllowed(ctx, db, role); allowed || err != nil {
		return allowed, err
	}
	providers, err := portalOAuthProviders(ctx, db, social)
	return len(providers) == 0, err
}

func portalOAuthProviders(ctx context.Context, db *sql.DB, social *oauth2x.Service) ([]portalOAuthProvider, error) {
	if social == nil || db == nil {
		return nil, nil
	}
	slugs := []string{oauth2x.ProviderGitHub, oauth2x.ProviderGoogle}
	var out []portalOAuthProvider
	for _, s := range slugs {
		ready, err := social.LoginConfigured(ctx, db, s)
		if err != nil {
			return nil, err
		}
		if ready {
			out = append(out, portalOAuthProvider{Provider: s, Label: FormatProviderLabel(s)})
		}
	}
	return out, nil
}

// renderLogin writes the portal login page. Inline-template (no panel layout)
// since it is served on the customer host; CSP nonce is applied to the form.
func (h *PortalHandlers) renderLogin(w http.ResponseWriter, r *http.Request, status int, d portalViewData) {
	if d.Gate == "" {
		d.Gate = r.FormValue("gate")
	}
	if h.portalGateExpired(r.Context(), d.Gate) {
		restartPortalVerification(w, r, d.Back)
		return
	}
	d.CSPNonce = middleware.CSPNonce(r.Context())
	d.CSRFToken = h.issuePortalCSRF(w)
	if h.OAuth2X != nil && h.DB != nil {
		d.OAuthProviders, _ = portalOAuthProviders(r.Context(), h.DB(), h.OAuth2X)
	}
	var buf bytes.Buffer
	if err := portalLoginTmpl.Execute(&buf, d); err != nil {
		http.Error(w, "render failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// Portal pages cannot depend on the protected backend for assets.
var portalLoginTmpl = template.Must(template.New("portal_login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in</title>
<style nonce="{{.CSPNonce}}">
 body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f1f5f9;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}
 .card{background:#fff;border-radius:16px;box-shadow:0 10px 30px rgba(0,0,0,.08);padding:28px;width:340px}
 h1{font-size:18px;margin:0 0 4px}
 p.sub{color:#64748b;font-size:13px;margin:0 0 18px}
 label{display:block;font-size:12px;color:#334155;margin:12px 0 4px}
 input[type=email],input[type=password]{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:10px;font-size:14px}
 .remember{display:flex;align-items:center;gap:8px;margin-top:14px}
 .remember input{width:auto}
 .remember span{font-size:13px;color:#334155}
 button{margin-top:16px;width:100%;padding:10px;border:0;border-radius:10px;background:#4f46e5;color:#fff;font-size:14px;cursor:pointer;cursor:pointer}
 .err{background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;border-radius:10px;padding:8px 10px;font-size:13px;margin-bottom:8px}
 .divider{display:flex;align-items:center;gap:8px;margin:18px 0 2px;color:#94a3b8;font-size:12px}
 .divider::before,.divider::after{content:"";flex:1;border-top:1px solid #e2e8f0}
 .oauth-btn{display:block;margin-top:10px;width:100%;box-sizing:border-box;padding:10px;border:1px solid #cbd5e1;border-radius:10px;background:#fff;font-size:14px;color:#334155;text-align:center;text-decoration:none;cursor:pointer;transition:background .15s}
 .oauth-btn:hover{background:#f8fafc}
</style></head><body>
<div class="card">
 <h1>Sign in</h1>
 <p class="sub">{{.Host}}</p>
 {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
 <form method="POST" action="/hpg-portal/login">
  {{if .Gate}}<input type="hidden" name="gate" value="{{.Gate}}">{{end}}
  <input type="hidden" name="back" value="{{.Back}}">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <label for="email">Email</label>
  <input id="email" name="email" type="email" autocomplete="username" autofocus required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <div class="remember">
   <input type="checkbox" id="remember_me" name="remember_me" value="1">
   <span>Remember me for 30 days</span>
  </div>
  <button type="submit">Sign in</button>
 </form>
 {{if .OAuthProviders}}
 <div class="divider">or continue with</div>
 {{range .OAuthProviders}}
 <a class="oauth-btn" href="/hpg-portal/oauth/{{.Provider}}?back={{$.Back}}{{if $.Gate}}&amp;gate={{$.Gate}}{{end}}">{{.Label}}</a>
 {{end}}
 {{else if .Error}}
 <p class="sub">If your first OIDC sign-in retired your password, open Account in the panel to set an access portal password.</p>
 {{end}}
</div>
</body></html>`))
