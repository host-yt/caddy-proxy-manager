package handlers

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	xnorm "golang.org/x/text/unicode/norm"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/oauth2x"
	"github.com/host-yt/caddy-proxy-manager/internal/oidc"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// OAuthIdentityHandlers manages the link/unlink UI for oauth_identities.
// Shared between /admin/oauth-identities and /app/oauth-identities routes.
type OAuthIdentityHandlers struct {
	Auth   *AuthHandlers
	DB     func() *sql.DB
	Logger *slog.Logger
}

type oauthIdentityRow struct {
	ID       int64
	Provider string
	Label    string // display-friendly provider name
	Email    string
	LinkedAt time.Time
}

// listIdentities returns the OAuth identities linked to userID.
func listIdentities(ctx context.Context, db *sql.DB, userID int64) ([]oauthIdentityRow, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT id, provider, COALESCE(email,''), linked_at
		   FROM oauth_identities WHERE user_id = ? ORDER BY linked_at ASC`,
		userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []oauthIdentityRow
	for rows.Next() {
		var row oauthIdentityRow
		if err := rows.Scan(&row.ID, &row.Provider, &row.Email, &row.LinkedAt); err != nil {
			continue
		}
		row.Label = FormatProviderLabel(row.Provider)
		out = append(out, row)
	}
	return out, rows.Err()
}

// rowQuerier is satisfied by both *sql.DB and *sql.Tx.
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Passkey removal and OAuth unlink must serialize before counting login methods.
func lockLoginMethods(ctx context.Context, tx *sql.Tx, userID int64) error {
	var id int64
	return tx.QueryRowContext(ctx, "SELECT id FROM users WHERE id = ?"+store.ForUpdate(), userID).Scan(&id)
}

// loginMethodCount counts usable panel logins left after the proposed removal.
// Pass zero for the credential type being kept. Any query error aborts removal.
func (h *AuthHandlers) loginMethodCount(ctx context.Context, q *sql.Tx, userID, excludeIdentityID, excludePasskeyID int64) (int, error) {
	var methods int

	// A portal password cannot replace the last panel login in SSO-only mode.
	var pwdSet int
	var role string
	if err := q.QueryRowContext(ctx,
		`SELECT COALESCE(password_set, 0), role FROM users WHERE id = ?`, userID,
	).Scan(&pwdSet, &role); err != nil {
		return 0, err
	}
	if pwdSet == 1 {
		allowed, err := passwordLoginAllowed(ctx, q, role)
		if err != nil {
			return 0, err
		}
		if allowed {
			methods++
		}
	}

	// Enrollment flags and last_used_at can also describe a key that needs a password.
	var passkeys int
	if err := q.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM webauthn_credentials
		 WHERE user_id = ? AND id <> ? AND last_passwordless_at IS NOT NULL`, userID, excludePasskeyID,
	).Scan(&passkeys); err != nil {
		return 0, err
	}
	methods += passkeys

	if h == nil {
		return methods, nil
	}
	// Match issuers byte for byte even on MySQL's case-insensitive collation.
	countLinks := func(provider, issuer string) (int, error) {
		var linked int
		err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_identities
			WHERE user_id = ? AND id <> ? AND subject <> ''
			  AND HEX(provider) = HEX(?) AND HEX(issuer) = HEX(?)`,
			userID, excludeIdentityID, provider, issuer,
		).Scan(&linked)
		return linked, err
	}
	if h.OIDC != nil {
		cfg, err := h.OIDC.ConfigFrom(ctx, q)
		if err != nil && !errors.Is(err, oidc.ErrSecretUnavailable) {
			return 0, err
		}
		if err == nil && validateOIDCSettings(cfg.Enabled, cfg.Issuer, cfg.ClientID, cfg.RedirectURL, true) == nil {
			linked, err := countLinks("oidc", cfg.Issuer)
			if err != nil {
				return 0, err
			}
			methods += linked
		}
	}
	if h.OAuth2X != nil {
		for _, provider := range []string{oauth2x.ProviderGitHub, oauth2x.ProviderGoogle} {
			linked, err := countLinks(provider, provider)
			if err != nil {
				return 0, err
			}
			if linked == 0 {
				continue
			}
			ready, err := h.OAuth2X.LoginConfigured(ctx, q, provider)
			if err != nil {
				return 0, err
			}
			if ready {
				methods += linked
			}
		}
	}
	return methods, nil
}

// List returns a JSON array of the caller's linked OAuth providers.
func (h *OAuthIdentityHandlers) List(w http.ResponseWriter, r *http.Request) {
	sess := middleware.SessionFromContext(r.Context())
	db := h.DB()
	if sess == nil || db == nil {
		http.Error(w, "auth required", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	rows, err := listIdentities(ctx, db, sess.UserID)
	if err != nil {
		h.Logger.Error("oauth identities list", "err", err, "user_id", sess.UserID)
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}
	type out struct {
		ID       int64  `json:"id"`
		Provider string `json:"provider"`
		Email    string `json:"email"`
		LinkedAt string `json:"linked_at"`
	}
	result := make([]out, 0, len(rows))
	for _, row := range rows {
		result = append(result, out{
			ID:       row.ID,
			Provider: row.Provider,
			Email:    row.Email,
			LinkedAt: row.LinkedAt.UTC().Format(time.RFC3339),
		})
	}
	writeJSON(w, http.StatusOK, result)
}

// Unlink removes one linked OAuth provider from the authenticated user.
// Returns 409 when it would remove the last login method.
func (h *OAuthIdentityHandlers) Unlink(w http.ResponseWriter, r *http.Request) {
	sess := middleware.SessionFromContext(r.Context())
	db := h.DB()
	if sess == nil || db == nil {
		http.Error(w, "auth required", http.StatusUnauthorized)
		return
	}
	// Target the exact identity row by its immutable id, not by provider: a user
	// can hold several rows for one provider (different issuers / config changes),
	// so a provider+LIMIT 1 delete could remove the wrong credential.
	identityID, idErr := strconv.ParseInt(strings.TrimSpace(chi.URLParam(r, "id")), 10, 64)
	if idErr != nil || identityID <= 0 {
		http.Error(w, "identity id required", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "unlink failed", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback() // no-op after a successful Commit

	if err := lockLoginMethods(ctx, tx, sess.UserID); err != nil {
		http.Error(w, "lookup failed", http.StatusInternalServerError)
		return
	}

	// Verify the identity exists and belongs to this user (ownership by user_id).
	var provider string
	var identityEmail string
	err = tx.QueryRowContext(ctx,
		`SELECT provider, COALESCE(email,'') FROM oauth_identities WHERE id = ? AND user_id = ? LIMIT 1`,
		identityID, sess.UserID,
	).Scan(&provider, &identityEmail)
	if err == sql.ErrNoRows {
		http.Error(w, "identity not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "lookup failed", http.StatusInternalServerError)
		return
	}

	// A stale identity may already be excluded from the usable methods.
	methods, cerr := h.Auth.loginMethodCount(ctx, tx, sess.UserID, identityID, 0)
	if cerr != nil {
		h.Logger.Error("oauth unlink count", "err", cerr, "user_id", sess.UserID)
		http.Error(w, "unlink failed", http.StatusInternalServerError)
		return
	}
	if methods == 0 {
		// Release the user lock and SQLite's single connection before auditing.
		rollbackLoginTx(tx, h.Logger)
		uid := sess.UserID
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: &uid, Action: "oauth.unlink.denied", Entity: "user",
			EntityID: itoa64(uid),
			Meta:     map[string]any{"provider": provider, "reason": "last_login_method"},
		})
		http.Error(w, "cannot remove last login method", http.StatusConflict)
		return
	}

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM oauth_identities WHERE id = ? AND user_id = ?`,
		identityID, sess.UserID,
	); err != nil {
		http.Error(w, "unlink failed", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, "unlink failed", http.StatusInternalServerError)
		return
	}

	uid := sess.UserID
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &uid, Action: "oauth.unlink", Entity: "user",
		EntityID: itoa64(uid),
		Meta: map[string]any{
			"provider": provider,
			"email":    identityEmail,
		},
	})
	w.WriteHeader(http.StatusNoContent)
}

// SaveIdentity upserts an OAuth identity row. Called from OIDCCallback on
// login and from the explicit link flow. Issuer is part of the unique key
// because subjects are only unique within an issuer.
//
// Ownership is IMMUTABLE: a duplicate (provider,issuer,subject) only refreshes
// the email, never reassigns user_id. Without this a duplicate insert from a
// second user could silently steal an already-linked identity (the precheck in
// the link flow is a separate statement, so a concurrent insert can race it).
// A duplicate owned by another user is reported via ErrIdentityOwnedByOther so
// callers can fail closed. The email refresh is itself gated on ownership: the
// IF() only updates email when the existing row's user_id matches this caller,
// so a foreign link attempt cannot mutate the real owner's stored email before
// the ownership check below rejects it (cross-account data corruption).
func SaveIdentity(ctx context.Context, db identityDB, userID int64, provider, subject, email, issuer string) error {
	var oauthIdentQ string
	if store.Driver() == "sqlite3" {
		oauthIdentQ = `INSERT INTO oauth_identities (user_id, provider, subject, email, issuer) VALUES (?, ?, ?, NULLIF(?, ''), ?) ON CONFLICT(provider, issuer, subject) DO UPDATE SET email=CASE WHEN user_id=excluded.user_id THEN COALESCE(excluded.email, email) ELSE email END`
	} else {
		oauthIdentQ = `INSERT INTO oauth_identities (user_id, provider, subject, email, issuer) VALUES (?, ?, ?, NULLIF(?, ''), ?) ON DUPLICATE KEY UPDATE email=IF(user_id=VALUES(user_id), COALESCE(VALUES(email), email), email)`
	}
	//nolint:gosec // Both dialects use fixed statements with bound identity values.
	_, err := db.ExecContext(ctx, oauthIdentQ, userID, provider, subject, email, issuer)
	if err != nil {
		return err
	}
	// Affected row counts cannot distinguish every duplicate on both drivers.
	owner, err := linkedIdentityOwner(ctx, db, provider, issuer, subject)
	if err != nil {
		return err
	}
	if owner != userID {
		return ErrIdentityOwnedByOther
	}
	return nil
}

// ErrIdentityOwnedByOther signals a duplicate (provider,issuer,subject) already
// linked to a different user - the caller must treat this as a hard failure.
var ErrIdentityOwnedByOther = fmt.Errorf("oauth identity already linked to another user")

// FormatProviderLabel returns a display-friendly name for a provider slug.
func FormatProviderLabel(p string) string {
	switch strings.ToLower(p) {
	case "github":
		return "GitHub"
	case "google":
		return "Google"
	case "microsoft":
		return "Microsoft"
	case "gitlab":
		return "GitLab"
	case "authentik":
		return "Authentik"
	default:
		if p == "" {
			return "Unknown"
		}
		return fmt.Sprintf("%s%s", strings.ToUpper(p[:1]), p[1:])
	}
}

// errIdentityNotExact is a linked identity that only collation-matched the
// callback's issuer/subject. Callers fail closed on it like any lookup error.
var errIdentityNotExact = errors.New("oauth identity matched only under collation")

// linkedIdentityOwner returns the user an exact (provider, issuer, subject)
// login identity is linked to. MySQL's utf8mb4_unicode_ci compares these
// case-, accent- and trailing-space-insensitively, so the stored values are
// re-checked byte for byte: a distinct provider subject that merely collates
// equal must not sign in as the linked account.
func linkedIdentityOwner(ctx context.Context, db identityDB, provider, issuer, subject string) (int64, error) {
	var (
		uid             int64
		gotIss, gotSubj string
	)
	err := db.QueryRowContext(ctx,
		`SELECT user_id, issuer, subject FROM oauth_identities WHERE provider = ? AND issuer = ? AND subject = ? LIMIT 1`,
		provider, issuer, subject,
	).Scan(&uid, &gotIss, &gotSubj)
	if err != nil {
		return 0, err
	}
	if gotIss != issuer || gotSubj != subject {
		return 0, errIdentityNotExact
	}
	return uid, nil
}

// identityDB is satisfied by *sql.DB and *sql.Tx.
type identityDB interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type providerIdentity struct {
	provider, subject, email, issuer string
}

var (
	errLocalEmailUnverified = errors.New("local email unverified")
	errProviderLinkRequired = errors.New("provider requires explicit account linking")
	errProviderOTPRequired  = errors.New("provider login requires local 2FA")
	errProviderMismatch     = errors.New("different identity already linked")
	errProviderPasskey      = errors.New("provider login requires a passkey")
	errProviderPolicy       = errors.New("provider login policy unavailable")
)

// A pending challenge grants no persistent link. The user can link after sign-in.
func (h *AuthHandlers) prepareProviderLogin(ctx context.Context, w http.ResponseWriter, r *http.Request,
	uid, epoch int64, role, email string, ident providerIdentity, byEmail bool) (int64, bool) {
	next, err := h.saveProviderIdentity(ctx, uid, epoch, ident, byEmail, nil)
	if err == nil {
		return next, true
	}
	if errors.Is(err, errProviderPolicy) {
		http.Error(w, "2FA policy unavailable, retry shortly", http.StatusServiceUnavailable)
		return 0, false
	}
	if errors.Is(err, errProviderPasskey) {
		claims, err := loadSessionClaims(ctx, h.DB(), uid)
		if err == nil && (claims.Epoch != epoch || claims.Role != role) {
			err = auth.ErrUserGone
		}
		if err != nil {
			h.denyStaleLogin(w, r, err)
			return 0, false
		}
		h.promptPasskey(ctx, w, r, claims, ident.provider)
		return 0, false
	}
	if errors.Is(err, errProviderOTPRequired) {
		h.startLogin2FA(ctx, w, r, uid, epoch, 0, email, role, ident.provider)
		return 0, false
	}
	action := "oauth.login.denied"
	if ident.provider == "oidc" {
		action = "oidc.login.denied"
	}
	var reason, flash string
	switch {
	case errors.Is(err, errLocalEmailUnverified):
		reason, flash = "local_email_unverified", "Verify+your+email+before+signing+in+with+SSO"
	case errors.Is(err, errProviderLinkRequired):
		reason, flash = "account_link_required", "Sign+in+with+an+existing+method+and+link+this+provider+in+Account.+If+you+cannot+sign+in,+contact+your+administrator."
	case errors.Is(err, errProviderMismatch):
		reason, flash = "subject_issuer_mismatch", "Sign+in+with+the+previously+linked+identity"
	case errors.Is(err, ErrIdentityOwnedByOther):
		reason, flash = "identity_owned_by_other", "This+account+belongs+to+another+user"
	default:
		h.Logger.Warn("provider login", "provider", ident.provider, "err", err, "user_id", uid)
		http.Error(w, "Sign-in failed. Try again.", http.StatusInternalServerError)
		return 0, false
	}
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, Action: action, Entity: "auth", EntityID: maskEmail(email),
		Meta: map[string]any{"reason": reason, "provider": ident.provider, "issuer": ident.issuer},
	})
	http.Redirect(w, r, "/auth/login?flash="+flash, http.StatusSeeOther)
	return 0, false
}

// saveProviderIdentity serializes first use and explicit links with account recovery.
// A returning provider must still own its link when the account row is locked.
func (h *AuthHandlers) saveProviderIdentity(ctx context.Context, uid, epoch int64, ident providerIdentity, byEmail bool, sess *auth.Session) (int64, error) {
	// Read policy before taking SQLite's connection. Check enrollment under the account lock.
	var required bool
	var policyErr error
	if byEmail && h.Admin2FARequired != nil {
		required, policyErr = h.Admin2FARequired()
	}
	db := h.DB()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer rollbackLoginTx(tx, h.Logger)
	var email, role, binding string
	var verified bool
	var adopted sql.NullBool
	//nolint:gosec // ForUpdate adds only the dialect's fixed locking clause.
	err = tx.QueryRowContext(ctx, "SELECT email, role, email_verified, sso_adopted, COALESCE(session_binding,'') FROM users WHERE id = ? AND is_active = 1 AND auth_epoch = ?"+store.ForUpdate(), uid, epoch).
		Scan(&email, &role, &verified, &adopted, &binding)
	if err != nil {
		return 0, err
	}
	owner, err := linkedIdentityOwner(ctx, tx, ident.provider, ident.issuer, ident.subject)
	fresh := errors.Is(err, sql.ErrNoRows)
	switch {
	case !fresh && err != nil:
		return 0, err
	case !fresh && owner != uid:
		return 0, ErrIdentityOwnedByOther
	case sess != nil:
		if sess.UserID != uid || sess.Epoch != epoch || sess.Email != email || (store.Driver() == "sqlite3" && !loginProofMatches(binding, sess.Binding)) {
			return 0, auth.ErrUserGone
		}
	case byEmail:
		if !verified {
			return 0, errLocalEmailUnverified
		}
		if !strings.EqualFold(email, xnorm.NFKC.String(ident.email)) {
			return 0, errIdentityNotExact
		}
	case fresh:
		return 0, auth.ErrUserGone
	}

	adopt := false
	if fresh && byEmail {
		var total, same int
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*), COUNT(CASE WHEN provider = ? THEN 1 END) FROM oauth_identities WHERE user_id = ?", ident.provider, uid,
		).Scan(&total, &same); err != nil {
			return 0, err
		}
		if same != 0 {
			return 0, errProviderMismatch
		}
		challenge, err := loginOTPRequired(ctx, tx, uid, epoch, email)
		if err != nil {
			return 0, err
		}
		if challenge {
			return 0, errProviderOTPRequired
		}
		if middleware.Admin2FARole(role) {
			if policyErr != nil {
				return 0, errProviderPolicy
			}
			if required {
				enrolled, err := hasLoginPasskey(ctx, tx, uid)
				if err != nil {
					return 0, errProviderPolicy
				}
				if enrolled {
					return 0, errProviderPasskey
				}
			}
		}
		if role == "client" && total == 0 {
			// A legacy account may have recovered and lost all evidence of SSO.
			if !adopted.Valid {
				return 0, errProviderLinkRequired
			}
			adopt = !adopted.Bool
		}
	}
	if adopt {
		// Older rows may have been marked verified before mailbox confirmation existed.
		// An empty OIDC hash always fails VerifyPasswordBounded, even if a
		// legacy password_set flag was stale.
		var hash string
		if ident.provider != "oidc" {
			hash, err = auth.HashPassword(rand.Text())
			if err != nil {
				return 0, err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, password_set = 0,
			sms_otp_pending_hash = NULL, sms_otp_pending_exp = NULL,
			email_otp_pending_hash = NULL, email_otp_pending_exp = NULL WHERE id = ?`, hash, uid); err != nil {
			return 0, err
		}
		epoch, _, err = revokeLoginMethodsTx(ctx, tx, uid, false)
		if err != nil {
			return 0, err
		}
	}
	if !adopted.Bool {
		if _, err := tx.ExecContext(ctx, "UPDATE users SET sso_adopted = 1 WHERE id = ?", uid); err != nil {
			return 0, err
		}
	}
	if err := SaveIdentity(ctx, tx, uid, ident.provider, ident.subject, ident.email, ident.issuer); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if adopt {
		h.Sessions.PublishEpoch(ctx, uid, epoch)
		// The committed epoch rejects old sessions. Let their keys expire:
		// a background purge could also delete the session we are about to mint.
		sessions, rdb := h.Sessions, h.RDB
		if sessions != nil || rdb != nil {
			go func() {
				cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
				defer cancel()
				sessions.InvalidateUserOTPs(cleanupCtx, nil, uid)
				middleware.InvalidateAdmin2FACache(cleanupCtx, rdb, uid)
			}()
		}
	}
	if fresh && h.Mailer != nil {
		body := []string{FormatProviderLabel(ident.provider) + " was linked to your account."}
		if adopt {
			body = append(body, "Your previous password, passkeys, reset links, sessions and API keys were retired.")
			if ident.provider == "oidc" {
				body = append(body, "To set a password for the access portal, sign in with SSO and open Account.")
			}
		}
		mailer, logger := h.Mailer, h.Logger
		go func() {
			noticeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 35*time.Second)
			defer cancel()
			loginMethodNotice(noticeCtx, mailer, logger, db, email, "", body...)
		}()
	}
	return epoch, nil
}

// provisionSSOUser creates an SSO-provisioned user, its client record when the
// role is client, and the identity link in one transaction. A client without a
// clients row has a session but no tenant, so a partial write must roll back.
func provisionSSOUser(ctx context.Context, db *sql.DB, email, role, fullName string, emailVerified bool,
	provider, subject, identEmail, issuer string) (int64, error) {
	// A random unusable password keeps password login unavailable until setup.
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return 0, err
	}
	dummyHash, err := auth.HashPassword(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		return 0, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO users (email, password_hash, password_set, role, full_name, is_active, email_verified, sso_adopted)
		 VALUES (?, ?, 0, ?, ?, 1, ?, 1)`,
		email, dummyHash, role, fullName, emailVerified)
	if err != nil {
		return 0, err
	}
	userID, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if role == "client" {
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO clients (user_id, display_name) VALUES (?, ?)", userID, fullName); err != nil {
			return 0, err
		}
	}
	if err := SaveIdentity(ctx, tx, userID, provider, subject, identEmail, issuer); err != nil {
		return 0, err
	}
	return userID, tx.Commit()
}
