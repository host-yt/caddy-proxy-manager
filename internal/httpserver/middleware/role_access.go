package middleware

import (
	"net/http"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

// The panel allow-lists live here so the router and the views share them: a
// link must never be rendered for a role the router then refuses.

// SupportReadPaths is what role=support may open under /admin.
var SupportReadPaths = []string{
	"/admin/map",
	"/admin/worldmap",
	"/admin/tunnels",
	"/admin/tunnels/*/bandwidth.json",
	"/admin/hosts/*/logs",
	"/admin/hosts/*/logs.json",
	"/admin/hosts/*/logs/stream",
	"/admin/hosts/*/logs/export",
	"/admin/waf",
	"/admin/waf.json",
	"/admin/waf/export",
	// AI assistant is read-only (tools are SELECT-only); support may use it.
	"/admin/ai/chat",
	"/admin/ai/chat/sessions",
	"/admin/ai/chat/sessions/*",
	"/admin/ai/chat/sessions/*/message",
	"/admin/hosts/*/rollups.json",
	"/admin/hosts/*/rollups.csv",
	// Self-service sign-in security; every handler acts on the session user.
	"/admin/account",
	"/admin/2fa",
	"/admin/passkeys",
	"/admin/passkeys/",
	"/admin/oauth-identities",
	"/admin/sessions",
}

// SupportWritePaths is what role=support may also write to.
var SupportWritePaths = []string{
	// Writes the assistant needs to persist its own conversation. Safe:
	// the tools it can run are read-only and never mutate HPG state.
	"/admin/ai/chat/sessions",
	"/admin/ai/chat/sessions/*",
	"/admin/ai/chat/sessions/*/message",
	"/admin/account",
	"/admin/2fa/*",
	"/admin/passkeys/*",
	"/admin/oauth-identities/*",
	"/admin/sessions/*",
}

// ConfinedAdminPaths is what a reseller or client-scoped admin may reach.
var ConfinedAdminPaths = []string{
	"/admin",              // dashboard
	"/admin/2fa/required", // 2FA enrollment gate
	"/admin/2fa*",         // self-service 2FA
	"/admin/account",      // own account
	"/admin/passkeys*",    // own passkeys
	"/admin/oauth-identities*",
	"/admin/sessions", // own sessions
	"/admin/sessions/*",
	"/admin/map",      // scoped by ScopeFilter to owned clients
	"/admin/worldmap", // scoped
	"/admin/ai/chat*", // scoped (tools filter to owned clients)
	// Tunnels: list scoped via adminClientScope, every {id} op gated by
	// scopeCheckPeer/Client (reseller-aware). Safe to expose in full.
	"/admin/tunnels*",
	// Hosts: list/export filtered by adminClientScope; every {id} op gated
	// by scopeCheckRoute; global taxonomy (host groups) denied internally.
	// Create is self-provisioning, so it is gated by selfProvisionScope:
	// reseller-admins create tenant-owned routes, restricted admins none.
	"/admin/hosts*",
	// Services: list filtered by adminClientScope; create/update/delete/
	// suspend/resume gated by scopeCheckClient/scopeCheckService.
	"/admin/services*",
	// Streams (L4): list filtered by client scope; every {id} op gated by
	// scopeCheckStream (resolves service -> client ownership); create
	// gated by selfProvisionScope (restricted admins bind no ports).
	"/admin/streams*",
	// Plans: reseller-admin sees global + own plans; create makes an
	// own-reseller plan; edit/delete gated by planManageable.
	"/admin/plans*",
	// Backend servers: reseller-admin sees global + own rows; create
	// makes an own-reseller row; edit/delete gated by serverManageable.
	"/admin/servers*",
	// Clients: list/export filtered by adminClientScope; every {id} op
	// gated by scopeCheckClient; create stamps the reseller_id and is
	// denied for restricted admins (they own no tenant to create under).
	"/admin/clients*",
	// Saved filters belong to the session user; only the clients view is
	// reachable here.
	"/admin/saved-filters/clients*",
	// /admin/search NOT allow-listed: AdminSearch unscoped (F3 to scope).
}

// SuperAdminPaths are pages whose handlers refuse every other role.
var SuperAdminPaths = []string{
	"/admin/audit/export",
	"/admin/legacy-aliases*",
	"/admin/mtls*",
	"/admin/resellers",
}

// ConfinedAdmin reports whether sess is limited to ConfinedAdminPaths.
// A super_admin never is: stale flags from a promotion must not lock the
// platform owner out of global infra.
// role=reseller stays confined even with no reseller_id: an orphaned reseller
// (its row deleted) must never widen into a platform admin.
func ConfinedAdmin(sess *auth.Session) bool {
	if sess == nil || sess.Role == "super_admin" {
		return false
	}
	return sess.ResellerID != 0 || sess.Restricted || sess.Role == "reseller"
}

// PanelPathVisible reports whether a page link to path works for the caller.
func PanelPathVisible(role string, confined bool, path string) bool {
	if role != "super_admin" && pathAllowed(path, SuperAdminPaths) {
		return false
	}
	if role == "support" && !pathAllowed(path, SupportReadPaths) {
		return false
	}
	return !confined || pathAllowed(path, ConfinedAdminPaths)
}

// RoleHome is the page a role lands on after sign-in; "" for roles with none.
func RoleHome(role string) string {
	switch role {
	case "client":
		return "/app"
	case "support":
		return "/admin/map" // the dashboard is not part of the read-only surface
	case "super_admin", "admin", "reseller":
		return "/admin"
	}
	return ""
}

// RedirectRoleHome sends a signed-in user who opens the root of a panel that
// is not theirs to their own start page instead of a bare 403.
func RedirectRoleHome(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := SessionFromContext(r.Context())
		root := strings.TrimSuffix(r.URL.Path, "/")
		if sess == nil || !isSafeMethod(r.Method) || (root != "/admin" && root != "/app") {
			next.ServeHTTP(w, r)
			return
		}
		home := RoleHome(sess.Role)
		if home == "" || home == root {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.RawQuery != "" {
			home += "?" + r.URL.RawQuery // keeps flash/err messages
		}
		http.Redirect(w, r, home, http.StatusSeeOther) //nolint:gosec // The destination is a constant local path.
	})
}
