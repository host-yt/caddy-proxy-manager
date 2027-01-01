package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
)

const apiKeyAllowlistField = "allowed_cidrs"

// apiKeyAllowlistForm reads and normalizes the submitted list. present is false
// when the field was not sent at all; errMsg is ready to show to the user.
func apiKeyAllowlistForm(r *http.Request) (list string, present bool, errMsg string) {
	lang := i18n.LangFromRequest(r)
	// Read the same sources as the handlers' other fields (query and any body
	// form), or a list sent there would be dropped and the key left open.
	// ParseMultipartForm also runs ParseForm.
	if err := r.ParseMultipartForm(1 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) { //nolint:gosec // VerifyCSRF caps the body of every session request
		return "", false, i18n.T(lang, "apikey_allow.err_missing")
	}
	values, present := r.Form[apiKeyAllowlistField]
	list, err := auth.ParseAPIKeyAllowlist(strings.Join(values, "\n"))
	if err == nil {
		return list, present, ""
	}
	var bad *auth.APIKeyAllowlistEntryError
	if errors.As(err, &bad) {
		return "", present, fmt.Sprintf(i18n.T(lang, "apikey_allow.err_entry"), bad.Entry)
	}
	return "", present, fmt.Sprintf(i18n.T(lang, "apikey_allow.err_too_many"), auth.APIKeyAllowlistMax)
}

// apiKeyRanges splits a stored list for display. A corrupt value is shown as
// it is, so it never looks like "any address".
func apiKeyRanges(stored string) []string {
	if stored == "" {
		return nil
	}
	return strings.Split(stored, ",")
}

func (h *AdminHandlers) APIKeysAllowlist(w http.ResponseWriter, r *http.Request) {
	updateAPIKeyAllowlist(w, r, h.DB(), h.Logger, "/admin/api-keys")
}

func (h *ClientHandlers) APIKeysAllowlist(w http.ResponseWriter, r *http.Request) {
	updateAPIKeyAllowlist(w, r, h.DB(), h.Logger, "/app/api-keys")
}

// updateAPIKeyAllowlist replaces the list on one of the caller's own live keys.
func updateAPIKeyAllowlist(w http.ResponseWriter, r *http.Request, db *sql.DB, logger *slog.Logger, back string) {
	sess := middleware.SessionFromContext(r.Context())
	if db == nil || sess == nil {
		http.Error(w, "no db / no session", http.StatusServiceUnavailable)
		return
	}
	lang := i18n.LangFromRequest(r)
	fail := func(key string) { redirectWithFlash(w, r, back, "", i18n.T(lang, key)) }

	list, present, errMsg := apiKeyAllowlistForm(r)
	if errMsg != "" {
		redirectWithFlash(w, r, back, "", errMsg)
		return
	}
	// A request without the field must not silently lift the restriction.
	if !present {
		fail("apikey_allow.err_missing")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		fail("apikey_allow.err_not_found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	// MySQL reports 0 affected rows for an unchanged value, so ownership is
	// decided by this read, not by the update result.
	var old string
	var revoked bool
	err = db.QueryRowContext(ctx,
		"SELECT allowed_cidrs, revoked_at IS NOT NULL FROM api_keys WHERE id = ? AND user_id = ?",
		id, sess.UserID).Scan(&old, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		fail("apikey_allow.err_not_found")
		return
	}
	if err == nil && revoked {
		fail("apikey_allow.err_revoked")
		return
	}
	if err == nil {
		_, err = db.ExecContext(ctx,
			"UPDATE api_keys SET allowed_cidrs = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
			list, id, sess.UserID)
	}
	if err != nil {
		logger.Error("api key allowlist update", "key_id", id, "err", err)
		fail("apikey_allow.err_save")
		return
	}
	audit.Write(ctx, db, logger, r, audit.Entry{
		UserID: &sess.UserID, Action: "api_key.allowlist.update", Entity: "api_key",
		EntityID: strconv.FormatInt(id, 10),
		Meta:     map[string]any{"old": apiKeyRanges(old), "new": apiKeyRanges(list)},
	})
	redirectWithFlash(w, r, back, i18n.T(lang, "apikey_allow.saved"), "")
}
