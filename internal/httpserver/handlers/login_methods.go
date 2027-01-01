package handlers

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/oauth2x"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

const passwordResetNotice = "Password updated. Passkeys and linked sign-ins were removed. Add them again in your account settings."

var errPasswordLoginDisabled = errors.New("password login is disabled")

// Two missing values must never count as a matching proof.
func loginProofMatches(expected, received string) bool {
	return expected != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(received)) == 1
}

// Each sentence is translated on its own, into the recipient's language.
func loginMethodNotice(ctx context.Context, mailer *mail.Mailer, logger *slog.Logger, db *sql.DB, email, fallback string, sentences ...string) {
	if mailer == nil {
		return
	}
	lang := i18n.Recipient(ctx, db, email, fallback)
	subject := i18n.Message(lang, "Hostyt Proxy sign-in methods changed")
	for i, s := range sentences {
		sentences[i] = i18n.Message(lang, s)
	}
	if err := mailer.Send(ctx, email, subject, "notice", map[string]string{"Subject": subject, "Body": strings.Join(sentences, " ")}); err != nil {
		logger.Warn("sign-in method notice", "err", err)
	}
}

func rollbackLoginTx(tx *sql.Tx, logger *slog.Logger) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		logger.Error("login transaction rollback", "err", err)
	}
}

// Both retired passwords and random provisioning hashes have password_set = 0.
// The portal still accepts passwords in SSO-only mode when it has no social login.
func canSetPortalPassword(ctx context.Context, db *sql.DB, sess *auth.Session, social *oauth2x.Service) bool {
	if sess == nil || sess.IsImpersonating() || sess.Role != "client" || sess.CSRFToken == "" || db == nil {
		return false
	}
	var one int
	if err := db.QueryRowContext(ctx, `SELECT 1 FROM users u WHERE u.id = ? AND u.auth_epoch = ?
		AND u.role = 'client' AND u.is_active = 1 AND u.password_set = 0
		AND EXISTS (SELECT 1 FROM oauth_identities WHERE user_id = u.id AND provider = 'oidc')`,
		sess.UserID, sess.Epoch).Scan(&one); err != nil {
		return false
	}
	allowed, err := portalPasswordAllowed(ctx, db, sess.Role, social)
	return err == nil && allowed
}

func (h *AuthHandlers) preparePortalPassword(ctx context.Context, w http.ResponseWriter, r *http.Request, payload map[string]string) bool {
	sess := middleware.SessionFromContext(r.Context())
	if r.Method != http.MethodPost || !canSetPortalPassword(ctx, h.DB(), sess, h.OAuth2X) {
		http.Error(w, "Password setup unavailable.", http.StatusForbidden)
		return false
	}
	if !middleware.ParseAuthForm(w, r) {
		return false
	}
	password := r.PostFormValue("password")
	if !loginProofMatches(password, r.PostFormValue("password_confirm")) {
		clientRedirectFlash(w, r, "/app/account", "", "Enter the same password twice, using at least 12 characters.")
		return false
	}
	if msg := newPasswordError(i18n.LangFromRequest(r), password); msg != "" {
		clientRedirectFlash(w, r, "/app/account", "", msg)
		return false
	}
	// Only the hash goes into the single-use, server-side OIDC state.
	err := auth.PanelPasswords.WithSlot(ctx, clientIPFromReq(r), func() error {
		var err error
		payload["portal_password_hash"], err = auth.HashPassword(password)
		return err
	})
	if err != nil {
		http.Error(w, "Password setup unavailable. Try again.", http.StatusServiceUnavailable)
		return false
	}
	payload["link_session"] = sess.CSRFToken
	return true
}

const (
	portalContinuePath        = "/auth/oidc/portal-password"
	portalContinueCookieName  = "hpg_portal_password"
	portalContinueRedisPrefix = "hpg:oidc-portal-password:"
)

type portalPasswordProof struct {
	Session, Issuer, Subject, Hash string
}

func (h *AuthHandlers) portalPasswordCallback(ctx context.Context, w http.ResponseWriter, r *http.Request, proof portalPasswordProof) {
	sess, err := h.Sessions.Load(ctx, r)
	if err != nil {
		http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
		return
	}
	if sess != nil {
		h.finishPortalPassword(ctx, w, r, sess, proof)
		return
	}

	// A cross-site callback (including its HTTP redirects) can lack a Strict
	// session cookie. Start a new navigation from a panel document. Only an
	// opaque, single-use handle leaves Redis, never the hash or session proof.
	token := rand.Text()
	data, err := json.Marshal(proof)
	if err != nil || h.RDB.Set(ctx, portalContinueRedisPrefix+token, data, onceCookieTTL*time.Second).Err() != nil {
		http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
		return
	}
	h.renderPortalPasswordContinue(w, r, token)
}

var portalPasswordContinueTmpl = template.Must(template.New("portal_password_continue").Parse(`<!doctype html><html lang="en"><title>Access portal password</title>
<meta http-equiv="refresh" content="0;url={{.}}">
<a href="{{.}}">Continue setting your access portal password</a></html>`))

func (h *AuthHandlers) renderPortalPasswordContinue(w http.ResponseWriter, r *http.Request, token string) {
	setOnceCookie(w, r, h.Sessions, portalContinueCookieName, portalContinuePath, token)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if err := portalPasswordContinueTmpl.Execute(w, portalContinuePath); err != nil {
		h.Logger.Error("render portal password continuation", "err", err)
	}
}

// PortalPasswordContinue resumes only the password branch of a verified callback.
func (h *AuthHandlers) PortalPasswordContinue(w http.ResponseWriter, r *http.Request) {
	token := takeOnceCookie(w, r, h.Sessions, portalContinueCookieName, portalContinuePath)
	if token == "" || h.RDB == nil {
		http.Error(w, "Password setup unavailable.", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	data, err := h.RDB.GetDel(ctx, portalContinueRedisPrefix+token).Bytes()
	var proof portalPasswordProof
	if err != nil || json.Unmarshal(data, &proof) != nil {
		http.Error(w, "Password setup expired. Try again.", http.StatusForbidden)
		return
	}
	h.finishPortalPassword(ctx, w, r, middleware.SessionFromContext(ctx), proof)
}

func (h *AuthHandlers) finishPortalPassword(ctx context.Context, w http.ResponseWriter, r *http.Request, sess *auth.Session, proof portalPasswordProof) {
	if err := h.setPortalPassword(ctx, sess, proof.Session, proof.Issuer, proof.Subject, proof.Hash); err != nil {
		h.Logger.Warn("portal password setup", "err", err)
		clientRedirectFlash(w, r, "/app/account", "", "Password not set. Try again with your linked SSO account.")
		return
	}
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &sess.UserID, Action: "portal.password.set", Entity: "user", EntityID: itoa64(sess.UserID),
	})
	clientRedirectFlash(w, r, "/app/account", "Access portal password set.", "")
}

// Serialize with unlink and recovery, then require the exact issuer and subject
// still to belong to the same account. This only adds a missing password.
func (h *AuthHandlers) setPortalPassword(ctx context.Context, sess *auth.Session, session, issuer, subject, hash string) error {
	if sess == nil || sess.IsImpersonating() || sess.Role != "client" || !loginProofMatches(sess.CSRFToken, session) || hash == "" {
		return auth.ErrUserGone
	}
	tx, err := h.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackLoginTx(tx, h.Logger)
	var binding string
	//nolint:gosec // ForUpdate adds only the dialect's fixed locking clause.
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(session_binding,'') FROM users WHERE id = ? AND auth_epoch = ?
		AND role = 'client' AND is_active = 1 AND password_set = 0`+store.ForUpdate(), sess.UserID, sess.Epoch).Scan(&binding)
	if err != nil {
		return err
	}
	if store.Driver() == "sqlite3" && !loginProofMatches(binding, sess.Binding) {
		return auth.ErrUserGone
	}
	owner, err := linkedIdentityOwner(ctx, tx, "oidc", issuer, subject)
	if err != nil {
		return err
	}
	if owner != sess.UserID {
		return ErrIdentityOwnedByOther
	}
	if _, err := tx.ExecContext(ctx, "UPDATE users SET password_hash = ?, password_set = 1 WHERE id = ?", hash, sess.UserID); err != nil {
		return err
	}
	if err := auth.InvalidateResetTokensTx(ctx, tx, sess.UserID); err != nil {
		return err
	}
	return tx.Commit()
}

func (h *AuthHandlers) resetPassword(ctx context.Context, db *sql.DB, token, password string) (int64, int64, int64, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, 0, err
	}
	defer rollbackLoginTx(tx, h.Logger)
	uid, err := auth.ConsumeResetTokenTx(ctx, tx, token)
	if err != nil {
		return 0, 0, 0, err
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return 0, 0, 0, err
	}
	// Reset and invitation links are delivered to the stored address.
	if _, err := tx.ExecContext(ctx, "UPDATE users SET password_hash = ?, password_set = 1, email_verified = 1 WHERE id = ?", hash, uid); err != nil {
		return 0, 0, 0, err
	}
	epoch, revoked, err := revokeLoginMethodsTx(ctx, tx, uid, true)
	if err != nil {
		return 0, 0, 0, err
	}
	return uid, epoch, revoked, tx.Commit()
}

// Recovery and first SSO adoption retire the previous credentials atomically.
func revokeLoginMethodsTx(ctx context.Context, tx *sql.Tx, uid int64, removeIdentities bool) (int64, int64, error) {
	if removeIdentities {
		// Only the new password will remain. Check the resulting role, including
		// any role change in this edit, while the account is still locked.
		var role string
		if err := tx.QueryRowContext(ctx, "SELECT role FROM users WHERE id = ?", uid).Scan(&role); err != nil {
			return 0, 0, err
		}
		if allowed, err := passwordLoginAllowed(ctx, tx, role); err != nil {
			return 0, 0, err
		} else if !allowed {
			return 0, 0, errPasswordLoginDisabled
		}
	}
	epoch, err := auth.BumpEpochTx(ctx, tx, uid)
	if err != nil {
		return 0, 0, err
	}
	if err := auth.InvalidateResetTokensTx(ctx, tx, uid); err != nil {
		return 0, 0, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM webauthn_credentials WHERE user_id = ?", uid); err != nil {
		return 0, 0, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE users SET has_passkey = 0 WHERE id = ?", uid); err != nil {
		return 0, 0, err
	}
	if removeIdentities {
		if _, err := tx.ExecContext(ctx, "DELETE FROM oauth_identities WHERE user_id = ?", uid); err != nil {
			return 0, 0, err
		}
	}
	res, err := tx.ExecContext(ctx, "UPDATE api_keys SET revoked_at = NOW() WHERE user_id = ? AND revoked_at IS NULL", uid)
	if err != nil {
		return 0, 0, err
	}
	keys, err := res.RowsAffected()
	return epoch, keys, err
}

// Passwordless users can confirm with a single-use code sent to their account address.
func (h *AuthHandlers) confirmLoginMethod(ctx context.Context, w http.ResponseWriter, r *http.Request, method string) bool {
	sess := middleware.SessionFromContext(r.Context())
	if h == nil || h.RDB == nil || sess == nil || sess.CSRFToken == "" || sess.IsImpersonating() || r.Method != http.MethodPost {
		http.Error(w, "Sign in again to add a login method.", http.StatusForbidden)
		return false
	}
	if !middleware.ParseAuthForm(w, r) {
		return false
	}
	db := h.DB()
	var hash, email string
	var passwordSet bool
	if db == nil || db.QueryRowContext(ctx,
		"SELECT password_hash, password_set, email FROM users WHERE id = ? AND auth_epoch = ? AND is_active = 1",
		sess.UserID, sess.Epoch).Scan(&hash, &passwordSet, &email) != nil || email != sess.Email {
		http.Error(w, "Account unavailable.", http.StatusForbidden)
		return false
	}
	proof := r.PostFormValue("confirmation")
	allowed, err := passwordLoginAllowed(ctx, db, sess.Role)
	if err != nil {
		http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
		return false
	}
	key := "hpg:confirm:" + sess.CSRFToken + ":" + method
	if proof != "" && (!passwordSet || !allowed) {
		want, err := h.RDB.GetDel(ctx, key).Result()
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(auth.EmailOTPHash(proof))) == 1 {
			return true
		}
		if !allowed || err == nil {
			http.Error(w, "Invalid or expired code. Request a new one.", http.StatusForbidden)
			return false
		}
	}
	if allowed && (passwordSet || proof != "") {
		ip := clientIPFromReq(r)
		if proof == "" || h.locked(ctx, email, ip) {
			http.Error(w, "Confirm your current password or try again later.", http.StatusForbidden)
			return false
		}
		// Only the status selects the response. Never echo verification details.
		status, _ := h.verifyLoginPassword(ctx, auth.PanelPasswords, email, ip, hash, proof, h.emailFailCount(ctx, email) >= loginFailMaxEmail)
		switch status {
		case 0:
			return true
		case http.StatusUnauthorized:
			http.Error(w, "Invalid email or password.", http.StatusUnauthorized)
		case http.StatusTooManyRequests:
			http.Error(w, "Sign-in is busy. Please try again.", http.StatusTooManyRequests)
		default:
			http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
		}
		return false
	}

	if active, _, err := checkResendCooldown(ctx, h.RDB, sess.UserID, "email"); active || err != nil {
		http.Error(w, "Please wait before requesting another code.", http.StatusTooManyRequests)
		return false
	}
	if n, err := countDailySends(ctx, h.RDB, sess.UserID, "email", time.Now().UTC().Format("20060102")); err != nil || n > otpDailyCap {
		http.Error(w, "Email delivery limit reached.", http.StatusTooManyRequests)
		return false
	}
	code := rand.Text()
	subject, what := "Confirm a new sign-in method", "add "+method+" to your account"
	if method == secondFactor {
		subject, what = "Confirm a security change", "change two-factor authentication"
	}
	lang := i18n.Recipient(ctx, h.DB(), email, i18n.LangFromRequest(r))
	subject = i18n.Message(lang, subject)
	body := i18n.Message(lang, "To "+what+", enter this code within five minutes. "+code)
	if h.Mailer == nil || h.RDB.Set(ctx, key, auth.EmailOTPHash(code), 5*time.Minute).Err() != nil ||
		h.Mailer.Send(ctx, email, subject, "notice", map[string]string{"Subject": subject, "Body": body}) != nil {
		http.Error(w, "Unable to send confirmation email.", http.StatusServiceUnavailable)
		return false
	}
	switch method {
	case "passkey":
		w.WriteHeader(http.StatusAccepted)
	case secondFactor:
		page := "/app/2fa"
		if strings.HasPrefix(r.URL.Path, "/admin/") {
			page = "/admin/2fa"
		}
		redirectWithFlash(w, r, page, "Enter the code from your email and submit again.", "")
	default:
		redirectWithFlash(w, r, oauth2LinkReturnURL(r), "Enter the code from your email and select the same provider again.", "")
	}
	return false
}

const secondFactor = "2fa"

// ConfirmSecondFactorChange asks for the password (or an emailed code) before a
// second factor is enrolled or removed: a session cookie alone is not enough.
func (h *AuthHandlers) ConfirmSecondFactorChange(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		if h.confirmLoginMethod(ctx, w, r, secondFactor) {
			next.ServeHTTP(w, r)
		}
	})
}

// Only the account form may start a link. The callback must use the same session.
func (h *AuthHandlers) providerStart(ctx context.Context, w http.ResponseWriter, r *http.Request, provider string, payload map[string]string) bool {
	if h.RDB == nil || h.Sessions == nil {
		http.Error(w, "Service unavailable.", http.StatusServiceUnavailable)
		return false
	}
	if r.Method == http.MethodGet && r.URL.Query().Get("link") != "1" {
		return true
	}
	if !h.confirmLoginMethod(ctx, w, r, provider) {
		return false
	}
	sess := middleware.SessionFromContext(r.Context())
	payload["link_user_id"] = itoa64(sess.UserID)
	payload["link_session"] = sess.CSRFToken
	return true
}
