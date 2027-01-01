package handlers

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// emailRegexp validates the basic shape of an email address.
var emailRegexp = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

const registerRateWindow = time.Minute

// registerRateKey is shared by all panel replicas. IPv6 clients count per /64.
func registerRateKey(ip string) string { return "hpg:rl:register:" + security.AuthIPKey(ip) }

// registerAllowed admits one attempt per client network per window. Without a
// Redis client (tests) there is no limit. An error must refuse the sign-up:
// every accepted one mails an address the visitor picked.
func (h *AuthHandlers) registerAllowed(ctx context.Context, ip string) (bool, error) {
	if h.RDB == nil || ip == "" {
		return true, nil
	}
	n, err := middleware.IncrWithTTL(ctx, h.RDB, registerRateKey(ip), registerRateWindow)
	return n == 1, err
}

type registerViewData struct {
	captchaViewData
	Email    string
	Error    string
	Flash    string
	CSPNonce string
	Lang     string
	Brand    Branding
}

func (h *AuthHandlers) stampRegister(r *http.Request, d registerViewData) registerViewData {
	d.CSPNonce, d.Lang = authBase(r)
	if db := h.DB(); db != nil {
		d.Brand = LoadBranding(r.Context(), db)
	}
	return d
}

func (h *AuthHandlers) renderRegister(w http.ResponseWriter, status int, data registerViewData) {
	data.captchaViewData = h.captchaView()
	data.Flash, data.Error = i18n.Message(data.Lang, data.Flash), i18n.Message(data.Lang, data.Error)
	var buf bytes.Buffer
	if err := h.Templates.Render(&buf, "register.html.tmpl", data); err != nil {
		h.Logger.Error("render register", "err", err)
		http.Error(w, "render failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// selfRegEnabled reads the toggle from the settings table.
func selfRegEnabled(ctx context.Context, db *sql.DB) bool {
	var v string
	_ = db.QueryRowContext(ctx,
		"SELECT value FROM settings WHERE `key` = 'auth.allow_self_registration' LIMIT 1",
	).Scan(&v)
	return v == "1"
}

// RegisterPage serves GET /auth/register.
// Redirects to login when the toggle is off.
func (h *AuthHandlers) RegisterPage(w http.ResponseWriter, r *http.Request) {
	db := h.DB()
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if db == nil || !selfRegEnabled(ctx, db) {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	nonce, lang := authBase(r)
	h.renderRegister(w, http.StatusOK, h.stampRegister(r, registerViewData{CSPNonce: nonce, Lang: lang}))
}

// Address edits retire all links. The signup stays pending until confirmation,
// even when an epoch change prevents automatic activation.
const pendingSignupSQL = `(role = 'client' AND is_active = 0 AND email_verified = 0 AND signup_pending = 1)`

// RegisterSubmit handles POST /auth/register.
func (h *AuthHandlers) RegisterSubmit(w http.ResponseWriter, r *http.Request) {
	if !middleware.ParseAuthForm(w, r) {
		return
	}
	db := h.DB()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if db == nil || !selfRegEnabled(ctx, db) {
		http.Error(w, "Registration is disabled.", http.StatusForbidden)
		return
	}

	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))

	lang := i18n.LangFromRequest(r)
	renderErr := func(status int, key string) {
		h.renderRegister(w, status, h.stampRegister(r, registerViewData{Email: email, Error: i18n.T(lang, key)}))
	}
	if len(email) > 254 || !emailRegexp.MatchString(email) {
		renderErr(http.StatusBadRequest, "register.bad_email")
		return
	}

	// Before the limit, so that a failed CAPTCHA does not cost the minute.
	if !h.captchaOK(ctx, r) {
		renderErr(http.StatusBadRequest, "err.captcha")
		return
	}

	ip := security.ClientIP(r)
	allowed, err := h.registerAllowed(ctx, ip)
	if err != nil {
		h.Logger.Error("register rate limit", "err", err)
		renderErr(http.StatusServiceUnavailable, "err.unavailable")
		return
	}
	if !allowed {
		w.Header().Set("Retry-After", "60")
		renderErr(http.StatusTooManyRequests, "register.too_many")
		return
	}

	tx, err := db.BeginTx(ctx, nil)
	internalErr := func(msg string, err error) {
		if tx != nil {
			rollbackLoginTx(tx, h.Logger)
		}
		h.Logger.Error(msg, "err", err)
		h.renderRegister(w, http.StatusInternalServerError, h.stampRegister(r, registerViewData{Error: "Server error."}))
	}
	if err != nil {
		internalErr("register begin tx", err)
		return
	}
	defer rollbackLoginTx(tx, h.Logger)

	// Insert first so simultaneous registrations resolve on the unique email.
	res, err := tx.ExecContext(ctx,
		`INSERT INTO users (email, password_hash, password_set, role, is_active, full_name, email_verified, signup_pending)
		 VALUES (?, '', 0, 'client', 0, ?, 0, 1)`,
		email, email,
	)
	if err != nil && !strings.Contains(err.Error(), "Duplicate entry") && !strings.Contains(err.Error(), "UNIQUE constraint") {
		internalErr("register insert user", err)
		return
	}
	// A taken address gets the same redirect as a new one, so the form does
	// not reveal which accounts exist. Only the mailbox owner learns why: MySQL
	// matches email case- and accent-insensitively, so the notice goes to the
	// stored address, never the typed one.
	if err != nil {
		// InnoDB holds a shared lock after a duplicate insert. Release it
		// before concurrent retries try to lock the same row for update.
		if err := tx.Rollback(); err != nil {
			internalErr("register rollback duplicate", err)
			return
		}
		tx, err = db.BeginTx(ctx, nil)
		if err != nil {
			internalErr("register begin lookup", err)
			return
		}
		defer rollbackLoginTx(tx, h.Logger)
		var (
			existing    int64
			storedEmail string
			pending     bool
		)
		// Only a pending signup can receive another activation link.
		//nolint:gosec // ForUpdate adds only the dialect's fixed locking clause.
		err = tx.QueryRowContext(ctx, `SELECT id, email, `+pendingSignupSQL+`
			FROM users WHERE email = ? LIMIT 1`+store.ForUpdate(), email).Scan(&existing, &storedEmail, &pending)
		if errors.Is(err, sql.ErrNoRows) {
			// The account was deleted or renamed between transactions.
			http.Redirect(w, r, registerDoneURL, http.StatusSeeOther)
			return
		}
		if err != nil {
			internalErr("register lookup", err)
			return
		}
		if pending {
			token, err := createEmailVerifyToken(ctx, tx, existing, storedEmail, nil)
			if err != nil {
				internalErr("register renew token", err)
				return
			}
			if err := tx.Commit(); err != nil {
				internalErr("register commit", err)
				return
			}
			h.sendVerification(ctx, existing, storedEmail, token, i18n.LangFromRequest(r))
			http.Redirect(w, r, registerDoneURL, http.StatusSeeOther)
			return
		}
		rollbackLoginTx(tx, h.Logger)
		if h.Mailer != nil {
			loginURL := strings.TrimRight(h.AppURL, "/") + "/auth/login"
			lang := i18n.Recipient(ctx, h.DB(), storedEmail, i18n.LangFromRequest(r))
			if serr := h.Mailer.Send(ctx, storedEmail, i18n.Message(lang, "Hostyt Proxy sign-up attempt"), "notice", map[string]any{
				"Subject": i18n.Message(lang, "You already have an account"),
				"Body": i18n.Message(lang, "Someone tried to register a new account with this email address, which already has one. "+
					"If it was you, sign in or reset your password at:\n\n"+loginURL+"\n\nOtherwise you can ignore this email."),
			}); serr != nil {
				h.Logger.Warn("register existing-account notice send", "err", serr, "user_id", existing)
			}
		}
		http.Redirect(w, r, registerDoneURL, http.StatusSeeOther)
		return
	}

	userID, err := res.LastInsertId()
	if err != nil {
		internalErr("register user id", err)
		return
	}
	// A reused SQLite ID may still have tokens from before delete-time cleanup.
	if _, err := tx.ExecContext(ctx, "DELETE FROM email_verifications WHERE user_id = ?", userID); err != nil {
		internalErr("register clear old verification tokens", err)
		return
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO clients (user_id, display_name) VALUES (?, ?)",
		userID, email,
	); err != nil {
		internalErr("register insert client", err)
		return
	}
	token, err := createEmailVerifyToken(ctx, tx, userID, email, nil)
	if err != nil {
		internalErr("register verify token", err)
		return
	}
	if err := tx.Commit(); err != nil {
		internalErr("register commit", err)
		return
	}

	// Record intended default plan in audit; service creation requires
	// backend_ip + node_group_id which self-registration cannot supply.
	var defaultPlanID string
	_ = db.QueryRowContext(ctx,
		"SELECT value FROM settings WHERE `key` = 'auth.default_plan_id' LIMIT 1",
	).Scan(&defaultPlanID)

	sess := middleware.SessionFromContext(r.Context())
	actor := "self"
	if sess != nil {
		actor = sess.Email
	}
	uid := userID
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &uid,
		Action: "auth.register", Entity: "user", EntityID: email,
		Meta: map[string]any{"ip": ip, "actor": actor, "default_plan_id": defaultPlanID},
	})

	h.sendVerification(ctx, userID, email, token, i18n.LangFromRequest(r))
	http.Redirect(w, r, registerDoneURL, http.StatusSeeOther)
}

const signupVerificationBody = "Set a password to verify your email and activate your account:\n\n"

func (h *AuthHandlers) sendVerification(ctx context.Context, userID int64, email, token, fallback string) {
	if h.Mailer != nil {
		verifyURL := strings.TrimRight(h.AppURL, "/") + "/auth/verify?token=" + token
		lang := i18n.Recipient(ctx, h.DB(), email, fallback)
		if serr := h.Mailer.Send(ctx, email, i18n.Message(lang, "Verify your Hostyt Proxy email"), "notice", map[string]any{
			"Subject": i18n.Message(lang, "Verify your email"),
			"Body":    i18n.Message(lang, signupVerificationBody+verifyURL+"\n\nThis link expires in 30 minutes."),
		}); serr != nil {
			h.Logger.Warn("register verify email send", "err", serr, "user_id", userID)
		}
	}
}

// registerDoneURL is the one answer to every accepted sign-up form, whether or
// not the address already had an account.
const registerDoneURL = "/auth/login?flash=Check+your+email+to+verify+your+account+before+signing+in"

// emailVerifyTokenTTL matches the password-reset link lifetime.
const emailVerifyTokenTTL = 30 * time.Minute

// Select the confirmation form without a second query parameter in the email.
// The token hash covers the prefix and active_epoch enforces the purpose in SQL.
const mailboxTokenPrefix = "mailbox."

// createEmailVerifyToken issues a one-time email-verification token. Stores
// only the sha256 hash (mirrors password_resets); returns the plaintext token.
func createEmailVerifyToken(ctx context.Context, tx *sql.Tx, userID int64, email string, activeEpoch *int64) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	plain := base64.RawURLEncoding.EncodeToString(b)
	if activeEpoch != nil {
		plain = mailboxTokenPrefix + plain
	}
	sum := sha256.Sum256([]byte(plain))
	hashHex := hex.EncodeToString(sum[:])
	// DB-side expiry: the consume path compares against NOW(), so a Go-side UTC
	// timestamp expires the token on issue wherever the DB runs ahead of UTC.
	//nolint:gosec // DateAddSecondsParam supplies only a fixed dialect expression.
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO email_verifications (user_id, email, active_epoch, token_hash, expires_at) VALUES (?, ?, ?, ?, "+
			store.DateAddSecondsParam()+")",
		userID, email, activeEpoch, hashHex, int(emailVerifyTokenTTL/time.Second),
	); err != nil {
		return "", err
	}
	return plain, nil
}

// Serialize requests on the account and send only to the stored address.
func (h *AuthHandlers) mailboxTokenIfDue(ctx context.Context, db *sql.DB, email string) (string, string, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer rollbackLoginTx(tx, h.Logger)
	var uid, epoch int64
	var destination string
	var active bool
	// Legacy links lack a destination and may need renewal after registration closes.
	//nolint:gosec // ForUpdate adds only the dialect's fixed locking clause.
	err = tx.QueryRowContext(ctx, `SELECT id, email, auth_epoch, is_active FROM users
		WHERE email = ? AND email_verified = 0 AND (is_active = 1 OR `+pendingSignupSQL+`)`+store.ForUpdate(),
		email).Scan(&uid, &destination, &epoch, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	var activeEpoch *int64
	if active {
		activeEpoch = &epoch
	}
	var recent int
	//nolint:gosec // DateSub uses a fixed one-minute interval.
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM email_verifications
		WHERE user_id = ? AND email = ? AND (active_epoch = ? OR (active_epoch IS NULL AND ? IS NULL))
		  AND created_at > `+store.DateSub(1, "MINUTE")+" LIMIT 1", uid, destination, activeEpoch, activeEpoch).Scan(&recent)
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	token, err := createEmailVerifyToken(ctx, tx, uid, destination, activeEpoch)
	if err != nil {
		return "", "", err
	}
	return destination, token, tx.Commit()
}

func (h *AuthHandlers) sendMailboxVerification(ctx context.Context, db *sql.DB, email, fallback string) {
	if h.Mailer == nil {
		return
	}
	destination, token, err := h.mailboxTokenIfDue(ctx, db, email)
	if err != nil {
		h.Logger.Warn("issue mailbox verification", "err", err)
		return
	}
	if token == "" {
		return
	}
	link := strings.TrimRight(h.AppURL, "/") + "/auth/verify?token=" + token
	body := signupVerificationBody + link + "\n\nThis link expires in 30 minutes."
	if strings.HasPrefix(token, mailboxTokenPrefix) {
		body = "Confirm your email to allow SSO sign-in to your existing account. This link expires in 30 minutes. " +
			"If you did not request it, ignore this message.\n\n" + link
	}
	lang := i18n.Recipient(ctx, db, destination, fallback)
	if err := h.Mailer.Send(ctx, destination, i18n.Message(lang, "Verify your Hostyt Proxy email"), "notice", map[string]any{
		"Subject": i18n.Message(lang, "Verify your email"),
		"Body":    i18n.Message(lang, body),
	}); err != nil {
		h.Logger.Warn("send mailbox verification", "err", err)
	}
}

// VerifyEmail leaves the link available until the owner submits the form.
func (h *AuthHandlers) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	h.renderReset(w, http.StatusOK, h.stampReset(r, resetViewData{
		Verify: true, VerifyMailbox: strings.HasPrefix(token, mailboxTokenPrefix), Token: token,
	}))
}

// VerifyEmailSubmit sets a password only for signups. Active accounts confirm the mailbox alone.
func (h *AuthHandlers) VerifyEmailSubmit(w http.ResponseWriter, r *http.Request) {
	if !middleware.ParseAuthForm(w, r) {
		return
	}
	token := strings.TrimSpace(r.PostForm.Get("token"))
	mailbox := strings.HasPrefix(token, mailboxTokenPrefix)
	password := r.PostForm.Get("password")
	if !mailbox {
		msg := newPasswordError(i18n.LangFromRequest(r), password)
		if token == "" || password != r.PostForm.Get("password_confirm") {
			msg = "Enter the same password of at least 12 characters twice."
		}
		if msg != "" {
			h.renderReset(w, http.StatusBadRequest, h.stampReset(r, resetViewData{Verify: true, Token: token, Error: msg}))
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	db := h.DB()
	if db == nil {
		http.Redirect(w, r, "/auth/login?flash=Server+unavailable", http.StatusSeeOther)
		return
	}
	sum := sha256.Sum256([]byte(token))
	hashHex := hex.EncodeToString(sum[:])

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		http.Redirect(w, r, "/auth/login?flash=Server+error", http.StatusSeeOther)
		return
	}
	defer rollbackLoginTx(tx, h.Logger)

	var userID int64
	var destination, email string
	// Compare addresses exactly even on case- and accent-insensitive databases.
	//nolint:gosec // ForUpdate adds only the dialect's fixed locking clause.
	err = tx.QueryRowContext(ctx,
		`SELECT u.id, v.email, u.email FROM email_verifications v JOIN users u ON u.id = v.user_id
		 WHERE v.token_hash = ? AND v.used_at IS NULL AND v.expires_at > NOW() AND v.email IS NOT NULL
		   AND u.email_verified = 0 AND u.is_active = ?
		   AND ((u.is_active = 0 AND u.role = 'client' AND u.signup_pending = 1 AND v.active_epoch IS NULL)
		     OR (u.is_active = 1 AND v.active_epoch = u.auth_epoch))`+store.ForUpdate(),
		hashHex, mailbox,
	).Scan(&userID, &destination, &email)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && destination != email) {
		http.Redirect(w, r, "/auth/login?flash=Verification+link+invalid+or+expired", http.StatusSeeOther)
		return
	}
	if err != nil {
		http.Redirect(w, r, "/auth/login?flash=Server+error", http.StatusSeeOther)
		return
	}
	var res sql.Result
	flash := "Email+verified.+Sign+in+with+SSO"
	if mailbox {
		res, err = tx.ExecContext(ctx, "UPDATE users SET email_verified = 1 WHERE id = ? AND is_active = 1 AND email_verified = 0", userID)
	} else {
		hash, hashErr := auth.HashPassword(password)
		if hashErr != nil {
			http.Redirect(w, r, "/auth/login?flash=Server+error", http.StatusSeeOther)
			return
		}
		// A later suspension must survive signup confirmation.
		res, err = tx.ExecContext(ctx,
			`UPDATE users SET email_verified = 1, password_hash = ?, password_set = 1, signup_pending = 0,
			        is_active = CASE WHEN auth_epoch = 0 THEN 1 ELSE is_active END
			  WHERE id = ? AND email = ? AND email_verified = 0 AND is_active = 0`, hash, userID, email)
		flash = "Email+verified+and+password+set"
	}
	if err != nil {
		http.Redirect(w, r, "/auth/login?flash=Server+error", http.StatusSeeOther)
		return
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		http.Redirect(w, r, "/auth/login?flash=Verification+link+invalid+or+expired", http.StatusSeeOther)
		return
	}
	if _, err := tx.ExecContext(ctx, "UPDATE email_verifications SET used_at = NOW() WHERE user_id = ? AND used_at IS NULL", userID); err != nil {
		http.Redirect(w, r, "/auth/login?flash=Server+error", http.StatusSeeOther)
		return
	}
	if err := tx.Commit(); err != nil {
		http.Redirect(w, r, "/auth/login?flash=Server+error", http.StatusSeeOther)
		return
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &userID, Action: "auth.email_verified", Entity: "user", EntityID: fmt.Sprintf("%d", userID),
	})
	http.Redirect(w, r, "/auth/login?flash="+flash, http.StatusSeeOther)
}
