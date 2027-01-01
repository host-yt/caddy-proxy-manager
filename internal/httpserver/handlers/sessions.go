package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
)

// SessionsHandlers serves the "active sessions" page of both panels. Every
// action is limited to the user of the current session.
type SessionsHandlers struct {
	Sessions *auth.Manager
	Admin    *AdminHandlers
	Client   *ClientHandlers
	Logger   *slog.Logger
}

type sessionsView struct {
	Sessions    []auth.SessionInfo
	HasOthers   bool
	Truncated   bool
	Unavailable bool
	// ReadOnly hides the actions an impersonating admin may not use.
	ReadOnly bool
}

type adminSessionsData struct {
	baseAdminData
	sessionsView
}

type clientSessionsData struct {
	baseAppData
	sessionsView
}

func sessionsPath(r *http.Request) string {
	if strings.HasPrefix(r.URL.Path, "/admin/") {
		return "/admin/sessions"
	}
	return "/app/sessions"
}

// Page renders GET /admin/sessions and GET /app/sessions.
func (h *SessionsHandlers) Page(w http.ResponseWriter, r *http.Request) {
	sess := middleware.SessionFromContext(r.Context())
	if sess == nil {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	v := sessionsView{ReadOnly: sess.IsImpersonating()}
	list, truncated, err := h.Sessions.ListSessions(r.Context(), r, sess)
	if err != nil {
		h.Logger.Error("list sessions", "user_id", sess.UserID, "err", err)
		v.Unavailable = true
	}
	v.Sessions, v.Truncated = list, truncated
	for _, s := range list {
		v.HasOthers = v.HasOthers || !s.Current
	}
	w.Header().Set("Cache-Control", "no-store")
	if sessionsPath(r) == "/admin/sessions" {
		h.Admin.render(w, "sessions", adminSessionsData{h.Admin.base(r, "Active sessions"), v})
		return
	}
	h.Client.render(w, "sessions", clientSessionsData{h.Client.base(r, "Active sessions"), v})
}

// Revoke handles POST .../sessions/revoke.
func (h *SessionsHandlers) Revoke(w http.ResponseWriter, r *http.Request) {
	sess := middleware.SessionFromContext(r.Context())
	if sess == nil {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	ended, err := h.Sessions.RevokeSession(r.Context(), r, sess.UserID, r.PostFormValue("session"))
	lang := i18n.LangFromRequest(r)
	fail := func(key string) { redirectWithFlash(w, r, sessionsPath(r), "", i18n.T(lang, key)) }
	switch {
	case errors.Is(err, auth.ErrSessionNotFound):
		fail("sessions.not_found")
	case errors.Is(err, auth.ErrCurrentSession):
		fail("sessions.use_logout")
	case err != nil:
		h.Logger.Error("revoke session", "user_id", sess.UserID, "err", err)
		fail("sessions.revoke_failed")
	default:
		h.audit(r, sess, "session.revoke", ended)
		redirectWithFlash(w, r, sessionsPath(r), i18n.T(lang, "sessions.revoked"), "")
	}
}

// RevokeOthers handles POST .../sessions/revoke-others.
func (h *SessionsHandlers) RevokeOthers(w http.ResponseWriter, r *http.Request) {
	sess := middleware.SessionFromContext(r.Context())
	if sess == nil {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	ended, err := h.Sessions.RevokeOtherSessions(r.Context(), r, sess.UserID)
	n := len(ended)
	if n > 0 || err == nil {
		h.audit(r, sess, "session.revoke_others", ended...)
	}
	lang := i18n.LangFromRequest(r)
	if err != nil {
		h.Logger.Error("revoke other sessions", "user_id", sess.UserID, "revoked", n, "err", err)
		redirectWithFlash(w, r, sessionsPath(r), "", i18n.T(lang, "sessions.revoke_others_failed"))
		return
	}
	redirectWithFlash(w, r, sessionsPath(r), fmt.Sprintf(i18n.T(lang, "sessions.revoked_others"), n), "")
}

// audit writes the caller's row and closes each impersonation that was ended.
func (h *SessionsHandlers) audit(r *http.Request, sess *auth.Session, action string, ended ...auth.RevokedSession) {
	var portal, support int
	for _, s := range ended {
		switch {
		case s.Portal:
			portal++
		case s.ImpersonatorUserID != 0:
			support++
		}
	}
	db := h.Admin.DB()
	audit.Write(r.Context(), db, h.Logger, r, audit.Entry{
		UserID: &sess.UserID, Action: action, Entity: "session",
		Meta: map[string]any{"count": len(ended), "portal": portal, "impersonation": support},
	})
	for _, s := range ended {
		if s.ImpersonatorUserID == 0 {
			continue
		}
		// The admin's own row must not carry the client's address and browser.
		reason, req := "ended_by_client", (*http.Request)(nil)
		if s.ImpersonatorUserID == sess.UserID {
			reason, req = "ended_by_admin", r
		}
		// The admin's own row: the client can export the audit rows that carry
		// the client's user id and must not learn who the admin is.
		audit.Write(r.Context(), db, h.Logger, req, audit.Entry{
			UserID: &s.ImpersonatorUserID, Action: "admin.impersonate.end", Entity: "user",
			EntityID: strconv.FormatInt(s.UserID, 10), Meta: map[string]any{"reason": reason},
		})
	}
}

// SettingsSession handles POST /admin/settings/session. super_admin only: the
// idle timeout signs out every user of the panel.
func (h *AdminHandlers) SettingsSession(w http.ResponseWriter, r *http.Request) {
	sess := h.guardSuperAdmin(w, r)
	if sess == nil {
		return
	}
	lang := i18n.LangFromRequest(r)
	const back = "/admin/settings#security"
	db := h.DB()
	if db == nil {
		redirectWithFlash(w, r, back, "", "db not ready")
		return
	}
	n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("idle_minutes")))
	if err != nil || (n != 0 && (n < auth.MinIdleMinutes || n > auth.MaxIdleMinutes)) {
		redirectWithFlash(w, r, back, "", i18n.T(lang, "sessions.idle_invalid"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := h.saveSettings(ctx, db, map[string]string{auth.IdleSettingKey: strconv.Itoa(n)}, false); err != nil {
		redirectWithFlash(w, r, back, "", "save failed: "+sanitizeErr(err))
		return
	}
	h.Sessions.ForgetIdleLimit()
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(sess), Action: "admin.settings.session", Entity: "settings",
		EntityID: auth.IdleSettingKey, Meta: map[string]any{"idle_minutes": n},
	})
	redirectWithFlash(w, r, back, i18n.T(lang, "sessions.idle_saved"), "")
}
