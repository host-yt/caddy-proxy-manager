package handlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// bcryptHash returns a bcrypt hash of pw with the default cost (Caddy's
// http_basic provider accepts bcrypt natively; cost 10 is standard).
func bcryptHash(pw []byte) ([]byte, error) {
	return bcrypt.GenerateFromPassword(pw, bcrypt.DefaultCost)
}

// Capture the route before checking scope. The write must match the same row.
func (h *AdminHandlers) routeBinding(ctx context.Context, routeID int64) (string, error) {
	if routeID == 0 {
		return "", nil
	}
	var binding string
	err := h.DB().QueryRowContext(ctx, "SELECT route_binding FROM routes WHERE id = ?", routeID).Scan(&binding)
	return binding, err
}

// BasicAuthAddUser handles POST /admin/hosts/{id}/basic-auth.
// Adds or updates a basic auth account for the route.
func (h *AdminHandlers) BasicAuthAddUser(w http.ResponseWriter, r *http.Request) {
	if h.DB() == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	routeID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || routeID <= 0 {
		http.Redirect(w, r, "/admin/hosts", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	sess := middleware.SessionFromContext(r.Context())
	binding, err := h.routeBinding(ctx, routeID)
	if err != nil || !h.scopeCheckRoute(ctx, sess, routeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	editURL := fmt.Sprintf("/admin/hosts/%d/edit", routeID)
	_ = r.ParseForm()
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	if !caddyapi.ValidBasicAuthUsername(username) {
		redirectWithFlash(w, r, editURL, "", "Use 1-128 characters without braces, colons or control characters for the username.")
		return
	}
	if len(password) < 8 {
		redirectWithFlash(w, r, editURL, "", "password must be at least 8 characters")
		return
	}
	hash, herr := bcryptHash([]byte(password))
	if herr != nil {
		redirectWithFlash(w, r, editURL, "", "hash error: "+sanitizeErr(herr))
		return
	}
	basicAuthQ := `INSERT INTO route_basic_auth_users (route_id, username, bcrypt_hash)
		SELECT id, ?, ? FROM routes WHERE id = ? AND route_binding = ? `
	if store.Driver() == "sqlite3" {
		basicAuthQ += `ON CONFLICT(route_id, username) DO UPDATE SET bcrypt_hash=excluded.bcrypt_hash`
	} else {
		basicAuthQ += `ON DUPLICATE KEY UPDATE bcrypt_hash=VALUES(bcrypt_hash)`
	}
	res, dbErr := h.DB().ExecContext(ctx, basicAuthQ, username, string(hash), routeID, binding)
	if dbErr != nil {
		redirectWithFlash(w, r, editURL, "", "save failed: "+sanitizeErr(dbErr))
		return
	}
	n, err := res.RowsAffected()
	if err != nil {
		redirectWithFlash(w, r, editURL, "", "save failed: "+sanitizeErr(err))
		return
	}
	if n == 0 {
		http.NotFound(w, r)
		return
	}
	if h.Routes != nil {
		h.Routes.SchedulePushForRoute(ctx, routeID)
	}
	redirectWithFlash(w, r, editURL, "User added", "")
}

// BasicAuthRemoveUser handles POST /admin/hosts/{id}/basic-auth/{uid}/delete.
// Removes one basic auth account from the route.
func (h *AdminHandlers) BasicAuthRemoveUser(w http.ResponseWriter, r *http.Request) {
	if h.DB() == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	routeID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || routeID <= 0 {
		http.Redirect(w, r, "/admin/hosts", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	sess := middleware.SessionFromContext(r.Context())
	binding, err := h.routeBinding(ctx, routeID)
	if err != nil || !h.scopeCheckRoute(ctx, sess, routeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	editURL := fmt.Sprintf("/admin/hosts/%d/edit", routeID)
	// Keyed by row id: a username is free text and must never shape a URL.
	uid, err := strconv.ParseInt(chi.URLParam(r, "uid"), 10, 64)
	if err != nil || uid <= 0 {
		redirectWithFlash(w, r, editURL, "", "invalid user")
		return
	}
	_, dbErr := h.DB().ExecContext(ctx,
		`DELETE FROM route_basic_auth_users WHERE id = ? AND route_id = ?
		 AND EXISTS (SELECT 1 FROM routes WHERE id = ? AND route_binding = ?)`,
		uid, routeID, routeID, binding)
	if dbErr != nil {
		redirectWithFlash(w, r, editURL, "", "delete failed: "+sanitizeErr(dbErr))
		return
	}
	if h.Routes != nil {
		h.Routes.SchedulePushForRoute(ctx, routeID)
	}
	redirectWithFlash(w, r, editURL, "User removed", "")
}
