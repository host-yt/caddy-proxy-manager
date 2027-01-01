package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// gdprExportAllowed authorizes GDPRExport. super_admin always passes; a scoped
// admin must resolve the target user to an in-scope client. Fails closed when
// no scope service is wired or the target has no resolvable client.
func (h *AdminHandlers) gdprExportAllowed(ctx context.Context, sess *auth.Session, targetUserID int64) bool {
	if sess == nil {
		return false
	}
	if sess.Role == "super_admin" {
		return true
	}
	if h.AdminScope == nil {
		return false
	}
	db := h.DB()
	if db == nil {
		return false
	}
	var clientID int64
	if err := db.QueryRowContext(ctx, "SELECT id FROM clients WHERE user_id = ?", targetUserID).Scan(&clientID); err != nil {
		return false
	}
	return h.scopeCheckClient(ctx, sess, clientID)
}

// GDPRExport returns a JSON dump of every personally-identifiable row for
// a single user: account data, sessions metadata, audit-log entries
// authored by them, routes/services they own. Admin-only.
//
// Sufficient for Article 15 data-portability requests. The export does
// NOT include hashed secrets (password_hash, totp_secret_enc, recovery_codes).
func (h *AdminHandlers) GDPRExport(w http.ResponseWriter, r *http.Request) {
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if id == 0 {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	sess := middleware.SessionFromContext(r.Context())
	if !h.gdprExportAllowed(ctx, sess, id) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	out := map[string]any{
		"exported_at": time.Now().UTC().Format(time.RFC3339),
		"user_id":     id,
	}

	user, err := selectUser(ctx, db, id)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	out["user"] = user

	out["api_keys"] = selectRows(ctx, db,
		"SELECT id, name, key_prefix, scopes, allowed_cidrs, created_at, last_used_at, expires_at, revoked_at FROM api_keys WHERE user_id = ?",
		id)
	out["audit_log"] = selectRows(ctx, db,
		"SELECT id, action, entity, entity_id, ip, user_agent, meta, created_at FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 5000",
		id)
	out["routes"] = selectRows(ctx, db,
		`SELECT r.id, r.domain, r.path_prefix, r.upstream_port, r.status, r.created_at
		 FROM routes r JOIN services sv ON sv.id = r.service_id
		 JOIN clients c ON c.id = sv.client_id WHERE c.user_id = ?`, id)
	out["route_domain_legacy_claims"] = selectRows(ctx, db,
		`SELECT l.route_id, l.prior_status, l.proof_reset FROM route_domain_legacy_claims l
		 JOIN routes r ON r.id = l.route_id JOIN services sv ON sv.id = r.service_id
		 JOIN clients c ON c.id = sv.client_id WHERE c.user_id = ?`, id)
	out["services"] = selectRows(ctx, db,
		`SELECT sv.id, sv.name, sv.backend_ip, sv.allowed_port_start, sv.allowed_port_end, sv.status, sv.created_at
		 FROM services sv JOIN clients c ON c.id = sv.client_id WHERE c.user_id = ?`, id)

	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(sess), Action: "gdpr.export", Entity: "user",
		EntityID: strconv.FormatInt(id, 10),
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=gdpr-user-%d.json", id))
	_ = json.NewEncoder(w).Encode(out)
}

const gdprDeleteTimeout = 10 * time.Minute

// GDPRDelete erases all PII for a user. Audit rows and aggregated counters
// stay, with the e-mail masked and the client address blanked. Cannot delete
// super_admin accounts to avoid lockouts.
func (h *AdminHandlers) GDPRDelete(w http.ResponseWriter, r *http.Request) {
	// Destructive + cross-tenant: super_admin only, regardless of scope wiring.
	if sess := middleware.SessionFromContext(r.Context()); sess == nil || sess.Role != "super_admin" {
		http.Error(w, "forbidden: super_admin only", http.StatusForbidden)
		return
	}
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if id == 0 {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	// Reading a large audit log outlasts the 30 s server limit, and a closed tab
	// must not cancel the erasure.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), gdprDeleteTimeout)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(gdprDeleteTimeout + 30*time.Second))

	account := "SELECT role, email, created_at FROM users WHERE id = ?"
	var role, email string
	var created time.Time
	if err := db.QueryRowContext(ctx, account, id).Scan(&role, &email, &created); err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	if role == "super_admin" {
		http.Error(w, "cannot delete a super_admin via GDPR; demote first", http.StatusForbidden)
		return
	}

	sess := middleware.SessionFromContext(r.Context())
	var requestedBy sql.NullInt64
	if sess != nil {
		requestedBy = sql.NullInt64{Int64: sess.UserID, Valid: true}
	}

	auditFailed := func(err error) {
		h.Logger.Warn("gdpr audit mask failed", "id", id, "err", err)
		http.Error(w, "audit mask failed", http.StatusInternalServerError)
	}
	erasure, err := auditErasure(ctx, db, id)
	if err != nil {
		auditFailed(err)
		return
	}
	prescan, err := store.PrescanAudit(ctx, db, erasure)
	if err != nil {
		auditFailed(err)
		return
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "tx begin failed", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback() //nolint:errcheck

	// A write first: it locks the account on both databases, and on SQLite a
	// transaction that starts with a read fails when another writer gets ahead.
	if _, err := tx.ExecContext(ctx, "UPDATE users SET role = role WHERE id = ?", id); err != nil {
		auditFailed(err)
		return
	}
	// The scan took a while: the role may have changed, and SQLite can have given
	// the id of a deleted account to somebody else.
	var emailNow string
	var createdNow time.Time
	err = tx.QueryRowContext(ctx, account, id).Scan(&role, &emailNow, &createdNow)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (emailNow != email || !createdNow.Equal(created))) {
		http.Error(w, "the account changed during the erasure; check it and try again", http.StatusConflict)
		return
	}
	if err != nil {
		auditFailed(err)
		return
	}
	if role == "super_admin" {
		http.Error(w, "cannot delete a super_admin via GDPR; demote first", http.StatusForbidden)
		return
	}
	scanned := erasure
	if erasure, err = auditErasure(ctx, tx, id); err != nil {
		auditFailed(err)
		return
	}
	// The scan is only good for the same rows.
	if erasure.ClientID != scanned.ClientID || erasure.From != scanned.From || erasure.ClientFrom != scanned.ClientFrom {
		prescan = nil
	}
	// Keep the id for FK integrity; the mask stands in for the address everywhere.
	mask := store.ErasedEmail(id)
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO data_deletions (user_id, email, requested_by, completed_at) VALUES (?, ?, ?, NOW())",
		id, mask, requestedBy); err != nil {
		http.Error(w, "log failed", http.StatusInternalServerError)
		return
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET email = ?, password_hash = '', password_set = 0, full_name = NULL,
		 phone_e164 = NULL, email_verified = 0, signup_pending = 0, has_passkey = 0,
		 totp_secret = NULL, totp_secret_enc = NULL, totp_enabled = 0,
		 totp_pending_secret = NULL, totp_pending_exp = NULL, totp_pending_attempts = 0,
		 sms_otp_enabled = 0, sms_otp_pending_hash = NULL, sms_otp_pending_exp = NULL,
		 email_otp_enabled = 0, email_otp_pending_hash = NULL, email_otp_pending_exp = NULL,
		 is_active = 0
		 WHERE id = ?`, mask, id); err != nil {
		h.Logger.Warn("gdpr user mask failed", "id", id, "err", err)
		http.Error(w, "user mask failed", http.StatusInternalServerError)
		return
	}
	// Remove derived rows that hold PII directly; audit rows stay for legal
	// hold with identifiable bits blanked. Any failure aborts the erasure.
	for _, q := range []string{
		"DELETE FROM api_keys WHERE user_id = ?",
		"DELETE FROM recovery_codes WHERE user_id = ?",
		"DELETE FROM password_resets WHERE user_id = ?",
		"DELETE FROM email_verifications WHERE user_id = ?",
		"DELETE FROM oauth_identities WHERE user_id = ?",
		"DELETE FROM webauthn_credentials WHERE user_id = ?",
		"DELETE FROM access_group_members WHERE user_id = ?",
		"DELETE FROM saved_filters WHERE user_id = ?",
		"DELETE FROM idempotency_keys WHERE user_id = ?", // cached API responses
		// Explicit child delete: SQLite may run without FK cascades.
		"DELETE FROM ai_chat_messages WHERE session_id IN (SELECT id FROM ai_chat_sessions WHERE user_id = ?)",
		"DELETE FROM ai_chat_sessions WHERE user_id = ?",
		"UPDATE clients SET display_name = NULL, notes = NULL, custom_fields = NULL WHERE user_id = ?",
	} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			h.Logger.Warn("gdpr cleanup failed", "id", id, "err", err)
			http.Error(w, "cleanup failed", http.StatusInternalServerError)
			return
		}
	}
	if err := store.EraseAudit(ctx, tx, []store.AuditErasure{erasure}, prescan); err != nil {
		auditFailed(err)
		return
	}
	// The epoch bump belongs to the same commit: a masked account whose bump
	// was lost would keep serving its old session until TTL.
	if _, err := auth.BumpEpochTx(ctx, tx, id); err != nil {
		h.Logger.Warn("gdpr epoch bump failed", "id", id, "err", err)
		http.Error(w, "epoch bump failed", http.StatusInternalServerError)
		return
	}

	if err := tx.Commit(); err != nil {
		http.Error(w, "commit failed", http.StatusInternalServerError)
		return
	}
	// The account is now masked + is_active=0; drop any live sessions so the
	// cookie path can't keep serving the erased user until session TTL.
	if h.Sessions != nil {
		if _, rerr := h.Sessions.PurgeUserSessions(ctx, id); rerr != nil {
			h.Logger.Error("gdpr erase: session purge", "user", id, "err", rerr)
		}
	}

	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(sess), Action: "gdpr.delete", Entity: "user",
		EntityID: strconv.FormatInt(id, 10),
	})
	redirectWithFlash(w, r, "/admin/users", fmt.Sprintf("User %d data erased (GDPR).", id), "")
}

// auditErasure collects what identifies the user in the audit log. Read it
// before the account is masked.
func auditErasure(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id int64) (store.AuditErasure, error) {
	e := store.AuditErasure{UserID: id, Through: store.AllAuditRows}
	if err := q.QueryRowContext(ctx, `SELECT u.email, COALESCE(c.id, 0) FROM users u
		LEFT JOIN clients c ON c.user_id = u.id WHERE u.id = ?`, id).Scan(&e.Email, &e.ClientID); err != nil {
		return e, err
	}
	if err := e.BoundByAccount(ctx, q); err != nil {
		return e, err
	}
	rows, err := q.QueryContext(ctx, "SELECT COALESCE(email, '') FROM oauth_identities WHERE user_id = ?", id)
	if err != nil {
		return e, err
	}
	defer rows.Close()
	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			return e, err
		}
		e.Linked = append(e.Linked, email)
	}
	return e, rows.Err()
}

// selectUser returns a non-sensitive user dump.
func selectUser(ctx context.Context, db *sql.DB, id int64) (map[string]any, error) {
	row := db.QueryRowContext(ctx,
		`SELECT id, email, role, full_name, is_active, totp_enabled,
		        last_login_at, created_at, updated_at
		 FROM users WHERE id = ?`, id)
	var (
		uid                  int64
		email, role          string
		fullName             sql.NullString
		isActive             bool
		totpEnabled          bool
		lastLogin            sql.NullTime
		createdAt, updatedAt time.Time
	)
	if err := row.Scan(&uid, &email, &role, &fullName, &isActive, &totpEnabled,
		&lastLogin, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	// Fetch linked OAuth identities for the GDPR export.
	linkedProviders := selectRows(ctx, db,
		`SELECT provider, issuer, subject, email, linked_at FROM oauth_identities WHERE user_id = ?`, id)
	return map[string]any{
		"id":               uid,
		"email":            email,
		"role":             role,
		"full_name":        nullToStr(fullName),
		"is_active":        isActive,
		"totp":             totpEnabled,
		"linked_providers": linkedProviders,
		"last_login_at":    nullToTime(lastLogin),
		"created_at":       createdAt,
		"updated_at":       updatedAt,
	}, nil
}

// selectRows returns each result row as a generic map.
func selectRows(ctx context.Context, db *sql.DB, q string, args ...any) []map[string]any {
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil
	}
	out := []map[string]any{}
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			continue
		}
		m := map[string]any{}
		for i, c := range cols {
			switch v := vals[i].(type) {
			case []byte:
				m[c] = string(v)
			default:
				m[c] = v
			}
		}
		out = append(out, m)
	}
	return out
}

func nullToStr(s sql.NullString) any {
	if !s.Valid {
		return nil
	}
	return s.String
}
func nullToTime(t sql.NullTime) any {
	if !t.Valid {
		return nil
	}
	return t.Time
}

// LegalDocAdmin upserts a legal document. Public viewers see it at /legal/{slug}.
func (h *AdminHandlers) LegalDocAdmin(w http.ResponseWriter, r *http.Request) {
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	slug := r.FormValue("slug")
	title := r.FormValue("title")
	body := r.FormValue("body")
	if slug == "" || title == "" {
		redirectWithFlash(w, r, "/admin/legal", "", "slug + title required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	sess := middleware.SessionFromContext(r.Context())
	var updatedBy sql.NullInt64
	if sess != nil {
		updatedBy = sql.NullInt64{Int64: sess.UserID, Valid: true}
	}
	var legalQ string
	if store.Driver() == "sqlite3" {
		legalQ = `INSERT INTO legal_documents (slug, title, body, updated_by) VALUES (?, ?, ?, ?) ON CONFLICT(slug) DO UPDATE SET title=excluded.title, body=excluded.body, updated_by=excluded.updated_by`
	} else {
		legalQ = `INSERT INTO legal_documents (slug, title, body, updated_by) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE title=VALUES(title), body=VALUES(body), updated_by=VALUES(updated_by)`
	}
	if _, err := db.ExecContext(ctx, legalQ, slug, title, body, updatedBy); err != nil {
		h.Logger.Warn("legal doc save failed", "err", err)
		redirectWithFlash(w, r, "/admin/legal", "", "save failed")
		return
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(sess), Action: "legal.update", Entity: "legal_documents", EntityID: slug,
	})
	redirectWithFlash(w, r, "/admin/legal", "Saved.", "")
}

// LegalDocPublic serves a stored legal document publicly (no auth).
// Renders the body as plain text wrapped in a minimal HTML shell so panel
// users + integrators can link to ToS / privacy from anywhere.
func LegalDocPublic(dbf func() *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		slug := chi.URLParam(r, "slug")
		if slug == "" {
			http.NotFound(w, r)
			return
		}
		db := dbf()
		if db == nil {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		var title, body string
		err := db.QueryRowContext(ctx,
			"SELECT title, body FROM legal_documents WHERE slug = ?", slug,
		).Scan(&title, &body)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, "lookup failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>"))
		_, _ = w.Write([]byte(htmlEscape(title)))
		_, _ = w.Write([]byte("</title></head><body style=\"max-width:760px;margin:2rem auto;font-family:system-ui;line-height:1.5;color:#222\"><h1>"))
		_, _ = w.Write([]byte(htmlEscape(title)))
		_, _ = w.Write([]byte("</h1><pre style=\"white-space:pre-wrap;font-family:inherit\">"))
		_, _ = w.Write([]byte(htmlEscape(body)))
		_, _ = w.Write([]byte("</pre></body></html>"))
	}
}

func htmlEscape(s string) string {
	r := []rune(s)
	out := make([]rune, 0, len(r))
	for _, c := range r {
		switch c {
		case '<':
			out = append(out, []rune("&lt;")...)
		case '>':
			out = append(out, []rune("&gt;")...)
		case '&':
			out = append(out, []rune("&amp;")...)
		case '"':
			out = append(out, []rune("&quot;")...)
		default:
			out = append(out, c)
		}
	}
	return string(out)
}
