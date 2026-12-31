package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/mtls"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

// MTLSRBACCheck handles GET /internal/mtls-rbac/{route_id}.
// Called by Caddy forward_auth on routes with mTLS path rules.
// Identifies the cert by X-Mtls-Serial + X-Mtls-Fingerprint; original path from X-Forwarded-Uri.
// Returns 200 when the cert's roles satisfy the path rule, 403 otherwise.
func (h *AdminHandlers) MTLSRBACCheck(w http.ResponseWriter, r *http.Request) {
	routeID, err := strconv.ParseInt(chi.URLParam(r, "route_id"), 10, 64)
	if err != nil || routeID <= 0 {
		http.Error(w, "bad route", http.StatusBadRequest)
		return
	}
	origURI := r.Header.Get("X-Forwarded-Uri")
	if origURI == "" {
		origURI = r.URL.Path
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	db := h.DB()
	if db == nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}

	// The subject header is set by the caller, and the entrypoint gate is an
	// IP allow-list covering the whole mesh plus every trusted proxy. Require
	// the panel-issued (node, route) token so only a node this route is placed
	// on can run checks for it, and re-verify that placement server-side.
	if !h.rbacCallerAllowed(ctx, db, r, routeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Load path rules for this route. No rules = no restriction.
	rows, err := db.QueryContext(ctx, `
		SELECT pr.path_pattern, ro.name
		  FROM mtls_path_rules pr
		  JOIN mtls_roles ro ON ro.id = pr.required_role_id
		 WHERE pr.route_id = ?
		 ORDER BY pr.id`, routeID)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	var rules []pathRule
	for rows.Next() {
		var p pathRule
		if err := rows.Scan(&p.Pattern, &p.RoleName); err != nil {
			http.Error(w, "db error", http.StatusInternalServerError)
			return
		}
		rules = append(rules, p)
	}
	// A partial rule set could omit the rule guarding this path: fail closed.
	if err := rows.Err(); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if len(rules) == 0 {
		w.WriteHeader(http.StatusOK)
		return
	}

	forms, ok := rbacPathForms(origURI)
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	// Every form the backend might route on must satisfy its most-specific rule.
	required := map[string]bool{}
	for _, p := range forms {
		for _, role := range mostSpecificRoles(p, rules) {
			required[role] = true
		}
	}
	if len(required) == 0 {
		// No rule matches this path - allow.
		w.WriteHeader(http.StatusOK)
		return
	}

	var caID int64
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(mtls_ca_id,0) FROM routes WHERE id=?", routeID).Scan(&caID); err != nil || caID == 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	// Identify the exact presented leaf (serial + DER fingerprint), never the
	// subject: subjects are not unique, so a subject match could borrow roles.
	serial := strings.TrimSpace(r.Header.Get("X-Mtls-Serial"))
	fp := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Mtls-Fingerprint")))
	if serial == "" || fp == "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var certID int64
	var certPEM string
	if err := db.QueryRowContext(ctx, `
		SELECT id, cert_pem FROM mtls_issued_certs
		 WHERE ca_id = ? AND serial = ? AND status = 'active'`, caID, serial).Scan(&certID, &certPEM); err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	leaf, err := mtls.ParseCert(certPEM)
	if err != nil || mtls.FingerprintOf(leaf) != fp || !time.Now().Before(leaf.NotAfter) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	for role := range required {
		var count int
		if err := db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM mtls_cert_roles cr
			  JOIN mtls_roles ro ON ro.id = cr.role_id
			 WHERE cr.cert_id = ? AND ro.name = ?`, certID, role).Scan(&count); err != nil || count == 0 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

// rbacCallerAllowed authenticates the forward_auth check subrequest.
//
// A valid caller presents the node id and the MAC the control plane wrote into
// that node's Caddy config, and the route must still be placed on that node
// (anchor placement or an active-active fan-out peer). Anything else - a host
// inside the mesh CIDR with no token, a token minted for a different route, a
// node the route has since moved off - is refused.
func (h *AdminHandlers) rbacCallerAllowed(ctx context.Context, db *sql.DB, r *http.Request, routeID int64) bool {
	token := strings.TrimSpace(r.Header.Get(security.MTLSRBACHeaderToken))
	nodeID, _ := strconv.ParseInt(strings.TrimSpace(r.Header.Get(security.MTLSRBACHeaderNode)), 10, 64)

	if token == "" || nodeID <= 0 || len(h.MTLSRBACKey) == 0 {
		// Upgrade window only: a fleet whose pushed config predates signed
		// checks. Loud, because it leaves the pre-fix trust model in place.
		if h.MTLSRBACAllowUnsigned {
			if h.Logger != nil {
				h.Logger.Warn("mtls rbac check accepted without node token (MTLS_RBAC_ALLOW_UNSIGNED)",
					"route_id", routeID, "ip", security.ClientIP(r))
			}
			return true
		}
		if h.Logger != nil {
			h.Logger.Warn("mtls rbac check rejected: missing or unverifiable node token",
				"route_id", routeID, "ip", security.ClientIP(r))
		}
		return false
	}
	if !security.VerifyMTLSRBACToken(h.MTLSRBACKey, nodeID, routeID, token) {
		if h.Logger != nil {
			h.Logger.Warn("mtls rbac check rejected: bad node token",
				"route_id", routeID, "node_id", nodeID, "ip", security.ClientIP(r))
		}
		return false
	}
	// Placement is re-read per check: a route that moved to another node stops
	// being checkable from the old one without waiting for a config push.
	var served int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM routes r
		 WHERE r.id = ?
		   AND (r.caddy_node_id = ?
		        OR EXISTS (SELECT 1 FROM route_node_assignments rna
		                    WHERE rna.route_id = r.id AND rna.node_id = ?))`,
		routeID, nodeID, nodeID).Scan(&served); err != nil || served == 0 {
		if h.Logger != nil {
			h.Logger.Warn("mtls rbac check rejected: route not served by node",
				"route_id", routeID, "node_id", nodeID, "err", err)
		}
		return false
	}
	return true
}

type pathRule struct {
	Pattern  string
	RoleName string
}

// rbacPathForms returns the decoded request path both as sent and cleaned, so
// percent-encoding or dot segments cannot dodge a rule. ok=false = reject.
func rbacPathForms(origURI string) ([]string, bool) {
	u, err := url.ParseRequestURI(origURI)
	if err != nil || !strings.HasPrefix(u.Path, "/") {
		return nil, false
	}
	p := u.Path
	// Decode until stable so double-encoded separators are seen as the backend may.
	for i := 0; i < 3 && strings.Contains(p, "%"); i++ {
		d, err := url.PathUnescape(p)
		if err != nil || d == p {
			break
		}
		p = d
	}
	if strings.ContainsAny(p, "\\\x00") {
		return nil, false
	}
	clean := path.Clean(p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}
	return []string{p, clean}, true
}

// mostSpecificRoles returns the roles of the most specific rules matching p:
// exact beats wildcard, longer prefix beats shorter, equal ties all apply.
// Backends may ignore case or serve a directory without its slash, so the
// loose reading is added to the strict one: it can only require more roles.
func mostSpecificRoles(p string, rules []pathRule) []string {
	return append(bestRoles(p, rules, pathMatchesPattern), bestRoles(p, rules, pathMatchesLoosely)...)
}

func bestRoles(p string, rules []pathRule, matches func(path, pattern string) bool) []string {
	best := -1
	var roles []string
	for _, rule := range rules {
		if !matches(p, rule.Pattern) {
			continue
		}
		score := len(rule.Pattern)
		if !strings.HasSuffix(rule.Pattern, "/*") {
			score += 1 << 20 // exact match outranks any prefix
		}
		switch {
		case score > best:
			best, roles = score, []string{rule.RoleName}
		case score == best:
			roles = append(roles, rule.RoleName)
		}
	}
	return roles
}

// pathMatchesPattern matches a request path against a rule pattern.
// Trailing "/*" = prefix match; otherwise exact match.
func pathMatchesPattern(path, pattern string) bool {
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(path, prefix)
	}
	return path == pattern
}

// pathMatchesLoosely ignores case, lets "/x/*" cover "/x", and reads stored
// patterns such as "x/*" or "/x*" as the author most likely meant them.
func pathMatchesLoosely(path, pattern string) bool {
	path, pattern = strings.ToLower(path), strings.ToLower(strings.TrimSpace(pattern))
	if !strings.HasPrefix(pattern, "/") {
		pattern = "/" + pattern
	}
	prefix, wild := strings.CutSuffix(pattern, "*")
	if !wild {
		return path == pattern
	}
	return strings.HasPrefix(path, prefix) || path+"/" == prefix
}

// validMTLSPathPattern accepts an absolute path with at most a trailing "*".
func validMTLSPathPattern(pattern string) bool {
	return strings.HasPrefix(pattern, "/") && len(pattern) <= 255 &&
		!strings.Contains(strings.TrimSuffix(pattern, "*"), "*")
}
