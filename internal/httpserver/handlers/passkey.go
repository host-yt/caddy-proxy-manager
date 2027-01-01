package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
	"github.com/host-yt/caddy-proxy-manager/internal/obs"
)

// PasskeyHandlers groups WebAuthn enrollment + login. WA is nil-safe: when
// it's nil all routes return 503 so the wider app keeps working before the
// admin configures App.URL correctly. Sessions / Mailer / DB plumbing comes
// from the surrounding handler bundle.
type PasskeyHandlers struct {
	DB       func() *sql.DB
	RDB      *redis.Client
	Sessions *auth.Manager
	Logger   *slog.Logger
	WA       *auth.WebAuthn
	Auth     *AuthHandlers
	Metrics  *obs.Metrics
}

// ---- enrollment ---------------------------------------------------------

// RegisterBegin returns the CredentialCreationOptions JSON the browser
// needs to call navigator.credentials.create(). Stores the matching session
// data in Redis under a random ticket; the finish endpoint reads it back.
//
// Auth: the caller must be a logged-in user (any role) - the route is
// mounted under both /admin/passkeys and /app/passkeys.
func (h *PasskeyHandlers) RegisterBegin(w http.ResponseWriter, r *http.Request) {
	if h.WA == nil {
		http.Error(w, "passkeys not configured", http.StatusServiceUnavailable)
		return
	}
	sess := middleware.SessionFromContext(r.Context())
	db := h.DB()
	if sess == nil || db == nil {
		http.Error(w, "auth required", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if !h.Auth.confirmLoginMethod(ctx, w, r, "passkey") {
		return
	}
	u, err := auth.LoadWAUser(ctx, db, sess.UserID)
	if err != nil {
		h.Logger.Error("passkey LoadWAUser failed", "err", err, "user_id", sess.UserID)
		http.Error(w, "load user failed", http.StatusInternalServerError)
		return
	}
	// Use the configured discoverability and user verification requirements.
	opts, sessionData, err := h.WA.Lib().BeginRegistration(u,
		webauthn.WithExclusions(currentDescriptors(u)),
	)
	if err != nil {
		h.Logger.Error("webauthn BeginRegistration", "err", err, "user_id", sess.UserID)
		http.Error(w, "begin failed", http.StatusInternalServerError)
		return
	}
	ticket, err := h.stash(ctx, "wa:reg:"+sess.CSRFToken+":", sessionData)
	if err != nil {
		http.Error(w, "stash failed", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "hpg_wa_reg", Value: ticket, Path: "/", HttpOnly: true,
		Secure: h.Sessions.CookieSecure(), SameSite: http.SameSiteLaxMode,
		Expires: time.Now().Add(auth.WebauthnTicketTTL),
	})
	writeJSON(w, http.StatusOK, opts)
}

// RegisterFinish persists the credential after the browser completes the
// ceremony. Expects raw JSON body produced by client-side
// `PublicKeyCredential.toJSON()` (passed through verbatim).
func (h *PasskeyHandlers) RegisterFinish(w http.ResponseWriter, r *http.Request) {
	if h.WA == nil || h.Auth == nil {
		http.Error(w, "passkeys not configured", http.StatusServiceUnavailable)
		return
	}
	sess := middleware.SessionFromContext(r.Context())
	db := h.DB()
	if sess == nil || db == nil {
		http.Error(w, "auth required", http.StatusUnauthorized)
		return
	}
	c, err := r.Cookie("hpg_wa_reg")
	if err != nil || c.Value == "" {
		http.Error(w, "no registration in progress", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	var sd webauthn.SessionData
	if err := h.consume(ctx, "wa:reg:"+sess.CSRFToken+":"+c.Value, &sd); err != nil {
		http.Error(w, "registration expired", http.StatusBadRequest)
		return
	}
	h.Sessions.ClearCookie(w, r, "hpg_wa_reg")

	parsed, err := protocol.ParseCredentialCreationResponseBody(r.Body)
	if err != nil {
		http.Error(w, "bad payload", http.StatusBadRequest)
		return
	}
	u, err := auth.LoadWAUser(ctx, db, sess.UserID)
	if err != nil {
		http.Error(w, "load user failed", http.StatusInternalServerError)
		return
	}
	cred, err := h.WA.Lib().CreateCredential(u, sd, parsed)
	if err != nil {
		h.Logger.Warn("webauthn CreateCredential", "err", err)
		http.Error(w, "credential rejected: "+sanitizeErr(err), http.StatusBadRequest)
		return
	}
	// Refuse to store a credential that cannot do UV: it would be unusable for
	// passwordless login anyway, and the user finds out now instead of later.
	if !cred.Flags.UserVerified {
		h.Metrics.PasskeyOp("register", "no_uv")
		http.Error(w, "this authenticator did not verify the user (PIN/biometrics required)", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		name = "Passkey"
	}
	if _, err := sess.SaveCredential(ctx, db, cred, name); err != nil {
		h.Metrics.PasskeyOp("register", "save_fail")
		http.Error(w, "save failed", http.StatusInternalServerError)
		return
	}
	h.Metrics.PasskeyOp("register", "success")
	uid := sess.UserID
	h.Sessions.InvalidateUserOTPs(ctx, db, uid)
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &uid, Action: "passkey.register", Entity: "user",
		EntityID: fmt.Sprintf("%d", uid),
		Meta:     map[string]any{"name": name},
	})
	middleware.InvalidateAdmin2FACache(ctx, h.RDB, uid)
	loginMethodNotice(ctx, h.Auth.Mailer, h.Logger, h.Auth.DB(), sess.Email, i18n.LangFromRequest(r), "A new passkey was added to your account.")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// List returns the user's enrolled passkeys (JSON; consumed by /account UI).
func (h *PasskeyHandlers) List(w http.ResponseWriter, r *http.Request) {
	sess := middleware.SessionFromContext(r.Context())
	db := h.DB()
	if sess == nil || db == nil {
		http.Error(w, "auth required", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	rows, err := db.QueryContext(ctx,
		`SELECT id, name, transports, last_used_at, created_at
		   FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at DESC`,
		sess.UserID)
	if err != nil {
		// Most common cause: webauthn_credentials table missing (migration
		// 30 hasn't run). Real cause goes to the server log, not the client.
		h.Logger.Error("passkey list query failed", "err", err, "user_id", sess.UserID)
		http.Error(w, "passkey list failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	type row struct {
		ID         int64      `json:"id"`
		Name       string     `json:"name"`
		Transports []string   `json:"transports"`
		LastUsed   *time.Time `json:"last_used_at,omitempty"`
		Created    time.Time  `json:"created_at"`
	}
	out := make([]row, 0, 4)
	for rows.Next() {
		var (
			id        int64
			name, ts  string
			lastUsed  sql.NullTime
			createdAt time.Time
		)
		if err := rows.Scan(&id, &name, &ts, &lastUsed, &createdAt); err != nil {
			continue
		}
		var tlist []string
		for _, t := range strings.Split(ts, ",") {
			if t = strings.TrimSpace(t); t != "" {
				tlist = append(tlist, t)
			}
		}
		r := row{ID: id, Name: name, Transports: tlist, Created: createdAt}
		if lastUsed.Valid {
			r.LastUsed = &lastUsed.Time
		}
		out = append(out, r)
	}
	writeJSON(w, http.StatusOK, out)
}

// Delete removes one of the user's own passkeys.
func (h *PasskeyHandlers) Delete(w http.ResponseWriter, r *http.Request) {
	sess := middleware.SessionFromContext(r.Context())
	db := h.DB()
	if sess == nil || db == nil {
		http.Error(w, "auth required", http.StatusUnauthorized)
		return
	}
	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	uid := sess.UserID
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	defer rollbackLoginTx(tx, h.Logger)
	if err := lockLoginMethods(ctx, tx, uid); err != nil {
		http.Error(w, "lookup failed", http.StatusInternalServerError)
		return
	}
	methods, err := h.Auth.loginMethodCount(ctx, tx, uid, 0, id)
	if err != nil {
		h.Logger.Error("passkey delete count", "err", err, "user_id", uid)
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	if methods == 0 {
		http.Error(w, "cannot remove last login method", http.StatusConflict)
		return
	}
	if err := auth.DeleteCredentialTx(ctx, tx, uid, id); errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "passkey not found", http.StatusNotFound)
		return
	} else if err != nil {
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	h.Sessions.InvalidateUserOTPs(ctx, db, uid)
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &uid, Action: "passkey.delete", Entity: "user",
		EntityID: fmt.Sprintf("%d", uid),
		Meta:     map[string]any{"credential_pk": id},
	})
	middleware.InvalidateAdmin2FACache(ctx, h.RDB, uid)
	w.WriteHeader(http.StatusNoContent)
}

// ---- login --------------------------------------------------------------

// Keep SessionData named so its JSON methods only handle the WebAuthn
// session. The first factor must survive the same Redis round trip.
type passkeyLogin struct {
	SessionData webauthn.SessionData `json:"session"`
	AccountID   int64                `json:"account_id,omitempty"`
	Epoch       int64                `json:"epoch,omitempty"`
	Generation  int64                `json:"generation,omitempty"`
	Via         string               `json:"via,omitempty"`
	Role        string               `json:"role,omitempty"`
	OIDCLoginID string               `json:"oidc_login_id,omitempty"`
}

// Older security keys need an allowCredentials list and may return no
// userHandle. Never issue that list based on an anonymous email lookup.
func (h *PasskeyHandlers) beginAccountChallenge(ctx context.Context, db *sql.DB, w http.ResponseWriter, c sessionClaims, via string) (*protocol.CredentialAssertion, error) {
	u, err := auth.LoadWAUser(ctx, db, c.UserID)
	if err != nil {
		return nil, err
	}
	opts, sd, err := h.WA.Lib().BeginLogin(u)
	if err != nil {
		return nil, err
	}
	loginID, _ := ctx.Value(oidcLoginKey{}).(string)
	err = h.stashLogin(ctx, w, passkeyLogin{
		SessionData: *sd, AccountID: c.UserID, Epoch: c.Epoch, Generation: c.Generation,
		Via: via, Role: c.Role, OIDCLoginID: loginID,
	})
	return opts, err
}

// LoginBegin produces an assertion request for discoverable-credential
// login (passwordless). Browser picks the credential; we resolve the user
// from credential_id at the finish step.
func (h *PasskeyHandlers) LoginBegin(w http.ResponseWriter, r *http.Request) {
	if h.WA == nil {
		http.Error(w, "passkeys not configured", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	opts, sessionData, err := h.WA.Lib().BeginDiscoverableLogin()
	if err != nil {
		h.Logger.Error("webauthn BeginDiscoverableLogin", "err", err)
		http.Error(w, "begin failed", http.StatusInternalServerError)
		return
	}
	if err := h.stashLogin(ctx, w, passkeyLogin{SessionData: *sessionData}); err != nil {
		http.Error(w, "stash failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

// The WebAuthn challenge is base64url. Use it to select this tab's HttpOnly
// ticket and bind the Redis lookup to the same challenge before GETDEL.
func loginTicketNames(challenge string) (cookie, prefix string) {
	return "hpg_wa_login_" + challenge, "wa:login:" + challenge + ":"
}

func (h *PasskeyHandlers) stashLogin(ctx context.Context, w http.ResponseWriter, login passkeyLogin) error {
	if h.Sessions == nil {
		return errors.New("session store unavailable")
	}
	name, prefix := loginTicketNames(login.SessionData.Challenge)
	ticket, err := h.stash(ctx, prefix, login)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure follows the configured session cookie policy.
		Name: name, Value: ticket, Path: "/", HttpOnly: true,
		Secure: h.Sessions.CookieSecure(), SameSite: http.SameSiteLaxMode,
		Expires: time.Now().Add(auth.WebauthnTicketTTL),
	})
	return nil
}

// A pre-upgrade cookie may still be live. Check its challenge without
// consuming it, since another tab could be finishing a different login.
func (h *PasskeyHandlers) legacyLoginTicket(ctx context.Context, r *http.Request, challenge string) *http.Cookie {
	c, err := r.Cookie("hpg_wa_login")
	if err != nil || c.Value == "" || h.RDB == nil {
		return nil
	}
	b, err := h.RDB.Get(ctx, "wa:login:"+c.Value).Bytes()
	var sd webauthn.SessionData
	if err != nil || json.Unmarshal(b, &sd) != nil || sd.Challenge != challenge {
		return nil
	}
	return c
}

func (h *PasskeyHandlers) consumeLogin(ctx context.Context, prefix string, c *http.Cookie) (passkeyLogin, error) {
	var login passkeyLogin
	var err error
	if c.Name == "hpg_wa_login" {
		// Generation 2 stored only SessionData and never had a password proof.
		err = h.consume(ctx, prefix+c.Value, &login.SessionData)
	} else {
		err = h.consume(ctx, prefix+c.Value, &login)
	}
	return login, err
}

// maxPasskeyAssertionBytes caps a login assertion (client data, authenticator
// data and a signature; no attestation chain).
const maxPasskeyAssertionBytes = 64 << 10

// LoginFinish verifies the assertion + creates a panel session. Returns a
// JSON {"redirect":"/admin"} or {"redirect":"/app"} so the JS knows where
// to navigate after success.
func (h *PasskeyHandlers) LoginFinish(w http.ResponseWriter, r *http.Request) {
	if h.WA == nil || h.Sessions == nil {
		http.Error(w, "passkeys not configured", http.StatusServiceUnavailable)
		return
	}
	db := h.DB()
	if db == nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}
	// Anonymous endpoint: without a session the CSRF middleware applies no
	// body cap, so bound the assertion before the JSON decoder buffers it.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPasskeyAssertionBytes))
	if err != nil {
		if errors.As(err, new(*http.MaxBytesError)) {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "bad payload", http.StatusBadRequest)
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		http.Error(w, "bad payload", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	challenge := parsed.Response.CollectedClientData.Challenge
	name, prefix := loginTicketNames(challenge)
	c, err := r.Cookie(name)
	if err != nil {
		c = h.legacyLoginTicket(ctx, r, challenge)
		prefix = "wa:login:"
	}
	if c == nil || c.Value == "" {
		http.Error(w, "no login in progress", http.StatusBadRequest)
		return
	}
	login, err := h.consumeLogin(ctx, prefix, c)
	if err != nil {
		http.Error(w, "login expired", http.StatusBadRequest)
		return
	}
	h.Sessions.ClearCookie(w, r, c.Name)

	var (
		resolvedUser *auth.WAUser
		cred         *webauthn.Credential
	)
	if login.AccountID != 0 {
		resolvedUser, err = auth.LoadWAUser(ctx, db, login.AccountID)
		if err == nil {
			cred, err = h.WA.Lib().ValidateLogin(resolvedUser, login.SessionData, parsed)
		}
	} else {
		cred, err = h.WA.Lib().ValidateDiscoverableLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
			u, err := auth.FindUserByCredentialID(ctx, db, rawID)
			if err != nil {
				return nil, err
			}
			resolvedUser = u
			return u, nil
		}, login.SessionData, parsed)
	}
	if err != nil || resolvedUser == nil {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			Action: "login.fail", Entity: "auth",
			Meta: map[string]any{"reason": "passkey_invalid", "err": fmt.Sprintf("%v", err)},
		})
		h.Metrics.PasskeyOp("login", "fail")
		h.Metrics.LoginEvent("fail", "passkey", "passkey")
		http.Error(w, "assertion rejected", http.StatusUnauthorized)
		return
	}
	// A passwordless assertion mints a full session audited as MFA, so the
	// assertion itself must carry the second factor. Checked here as well as
	// requested in the options: a session stashed before this became required
	// would otherwise let the library skip the check.
	if !cred.Flags.UserVerified {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &resolvedUser.ID, Action: "login.fail", Entity: "auth", EntityID: resolvedUser.Email,
			Meta: map[string]any{"reason": "passkey_no_user_verification", "via": "passkey"},
		})
		h.Metrics.PasskeyOp("login", "no_uv")
		h.Metrics.LoginEvent("fail", "passkey", "passkey")
		http.Error(w, "Passkey did not verify the user. Use another sign-in method and enroll a PIN or biometric passkey. If mandatory 2FA blocks password sign-in, use password reset at /auth/forgot where allowed or contact your administrator.", http.StatusUnauthorized)
		return
	}
	// AUTH-05: a non-advancing counter (or the library's clone warning) means a
	// cloned authenticator - two copies of the private key in use. Reject the
	// assertion and audit high-severity instead of silently bumping. A 0/0
	// counter (authenticator without a counter) is not a regression.
	stored, _ := auth.StoredSignCount(ctx, db, cred.ID)
	if auth.SignCountRegressed(stored, cred.Authenticator.SignCount, cred.Authenticator.CloneWarning) {
		// Feed the shared per-user 2FA failure counter (AUTH-01) so a clone
		// hammering the assertion contributes to the same hard lock.
		if h.RDB != nil {
			key := fmt.Sprintf("hpg:2fa:fail:%d", resolvedUser.ID)
			_, _ = middleware.IncrWithTTL(ctx, h.RDB, key, 15*time.Minute)
		}
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &resolvedUser.ID, Action: "login.fail", Entity: "auth", EntityID: resolvedUser.Email,
			Meta: map[string]any{
				"reason": "passkey_clone_detected", "severity": "high", "via": "passkey",
				"stored_count": stored, "asserted_count": cred.Authenticator.SignCount,
				"clone_warning": cred.Authenticator.CloneWarning,
			},
		})
		h.Metrics.PasskeyOp("login", "fail")
		h.Metrics.LoginEvent("fail", "passkey", "passkey")
		http.Error(w, "assertion rejected", http.StatusUnauthorized)
		return
	}
	if err := auth.BumpSignCount(ctx, db, cred.ID, cred.Authenticator.SignCount); err != nil {
		h.Logger.Warn("webauthn sign count update", "err", err)
	}

	// Resolve every session claim from the users row, mirroring password login.
	claims, cerr := loadSessionClaims(ctx, db, resolvedUser.ID)
	var credentialPK, credentialOwner int64
	if cerr != nil || db.QueryRowContext(ctx,
		"SELECT id, user_id FROM webauthn_credentials WHERE credential_id = ?", cred.ID,
	).Scan(&credentialPK, &credentialOwner) != nil || credentialOwner != resolvedUser.ID {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &resolvedUser.ID, Action: "login.fail", Entity: "auth", EntityID: resolvedUser.Email,
			Meta: map[string]any{"reason": "disabled", "via": "passkey"},
		})
		http.Error(w, "account disabled", http.StatusForbidden)
		return
	}
	via := "passkey"
	if login.AccountID != 0 {
		// Jump policy depends on the role, which can change without an epoch bump.
		if claims.Epoch != login.Epoch || claims.Generation != login.Generation || (login.Via == "sso" && claims.Role != login.Role) {
			http.Error(w, "Account changed. Please sign in again.", http.StatusUnauthorized)
			return
		}
		via = login.Via
		if via == "" {
			// Older account-bound tickets were only issued after a password.
			via = "password"
		}
	}
	role := claims.Role
	if _, err := h.Sessions.Create(ctx, w, r, newSessionFor(claims)); err != nil {
		h.Logger.Error("session create", "err", err)
		http.Error(w, "session create failed", http.StatusInternalServerError)
		return
	}
	recordOIDCLogin(ctx, db, h.Logger, via, login.OIDCLoginID)
	// Only a completed discoverable sign-in proves the credential works alone.
	// Bind the proof to this enrollment even if the same key is registered again.
	if login.AccountID == 0 {
		if _, err := db.ExecContext(ctx, `UPDATE webauthn_credentials SET last_passwordless_at = NOW()
			WHERE id = ? AND user_id = ? AND credential_id = ?`, credentialPK, resolvedUser.ID, cred.ID); err != nil {
			h.Logger.Warn("record passwordless passkey login", "err", err)
		}
	}
	_, _ = db.ExecContext(ctx, `UPDATE users SET last_login_at = NOW() WHERE id = ?`, resolvedUser.ID)
	action := "login.success"
	if via == "sso" {
		action = "sso_jump.success"
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &resolvedUser.ID, Action: action, Entity: "auth", EntityID: resolvedUser.Email,
		// uv records what the assertion actually proved, not the credential type.
		Meta: map[string]any{"role": role, "via": via, "mfa": "passkey", "uv": true},
	})
	h.Metrics.PasskeyOp("login", "success")
	h.Metrics.LoginEvent("success", via, "passkey")
	h.Metrics.SessionEvent("create")
	writeJSON(w, http.StatusOK, map[string]any{"redirect": loginHome(role)})
}

// ---- helpers ------------------------------------------------------------

func (h *PasskeyHandlers) stash(ctx context.Context, prefix string, sd any) (string, error) {
	if h.RDB == nil {
		return "", errors.New("passkey store unavailable")
	}
	ticket, err := auth.NewSessionTicket()
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(sd)
	if err != nil {
		return "", err
	}
	if err := h.RDB.Set(ctx, prefix+ticket, b, auth.WebauthnTicketTTL).Err(); err != nil {
		return "", err
	}
	return ticket, nil
}

func (h *PasskeyHandlers) consume(ctx context.Context, key string, out any) error {
	if h.RDB == nil {
		return errors.New("passkey store unavailable")
	}
	// GETDEL: exactly one concurrent finisher gets the challenge.
	b, err := h.RDB.GetDel(ctx, key).Bytes()
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func currentDescriptors(u *auth.WAUser) []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(u.Creds))
	for _, c := range u.Creds {
		out = append(out, c.Descriptor())
	}
	return out
}

// errPasskeyUnauthorized is returned by Validate*Login when the credential
// is unknown - kept as an explicit constant in case future audit logic
// needs to distinguish "unknown credential" from "bad signature".
var errPasskeyUnauthorized = errors.New("passkey: unauthorized")

var _ = errPasskeyUnauthorized
