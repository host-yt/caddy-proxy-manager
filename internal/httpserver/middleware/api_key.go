package middleware

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

type apiKeyCtxKey int

const apiCallerKey apiKeyCtxKey = 1

// APICaller is the resolved authenticated principal for an API request.
type APICaller struct {
	UserID int64
	KeyID  int64
	Role   string
	// Scopes carried by the API key. Empty grants nothing: legacy unscoped
	// keys were migrated to an explicit scope set (migration 00165).
	Scopes []string
}

// HasScope reports whether the caller carries any of the given scopes.
// Deny by default: a key with no scopes passes no check.
func (c *APICaller) HasScope(want ...string) bool {
	if c == nil {
		return false
	}
	for _, s := range c.Scopes {
		for _, w := range want {
			if s == w {
				return true
			}
		}
	}
	return false
}

// APIKeyAuth verifies the `Authorization: Bearer hpg_...` header and
// attaches an APICaller to the context. 401 on missing/invalid.
//
// Caps every JSON request body at 1 MiB (API surface accepts small
// payloads only - services/routes/nodes JSON is <1 KiB in practice).
// Without this cap a single bearer-authed call could pin memory.
func APIKeyAuth(db func() *sql.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := r.Header.Get("Authorization")
			if !strings.HasPrefix(h, "Bearer ") {
				writeJSONErr(w, http.StatusUnauthorized, "missing bearer token")
				return
			}
			token := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
			d := db()
			if d == nil {
				writeJSONErr(w, http.StatusServiceUnavailable, "db not ready")
				return
			}
			// Bound the auth DB work: a slow/saturated DB must not pin an API
			// request for the full request timeout (chi 30s) just to verify a
			// bearer. 3s is ample for two indexed lookups.
			authCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			defer cancel()
			clientIP := security.ClientIP(r)
			uid, keyID, role, scopes, err := auth.VerifyAPIKey(authCtx, d, token, clientIP)
			if errors.Is(err, auth.ErrAPIKeyThrottled) {
				// Not a credential verdict: the Argon2 compat path is over
				// budget. Say so, so a legitimate legacy key retries instead
				// of being read as revoked.
				w.Header().Set("Retry-After", "60")
				writeJSONErr(w, http.StatusTooManyRequests, "api key verification throttled; retry")
				return
			}
			if err != nil {
				// Audit failed attempts for hpg_-prefixed tokens only; garbage
				// or absent headers are too noisy to be actionable.
				if strings.HasPrefix(token, "hpg_") && len(token) > 12 {
					prefix := token[4:12] // 8-char prefix after "hpg_"
					action := "api_key.auth_failure"
					if errors.Is(err, auth.ErrAPIKeyIPDenied) {
						action = "api_key.ip_denied"
					}
					audit.Write(authCtx, d, nil, r, audit.Entry{
						ActorType: audit.ActorAPI,
						Action:    action,
						Entity:    "api_key",
						Meta:      map[string]any{"prefix": prefix},
					})
				}
				// Same answer for a denied address, so it does not confirm that
				// the prefix exists.
				writeJSONErr(w, http.StatusUnauthorized, "invalid token")
				return
			}
			// Support is read-only everywhere. The panel no longer lets support
			// mint keys, but keys issued before a demotion (or before the
			// panel restriction) still resolve to the live support role here.
			if role == "support" && !safeMethod(r.Method) {
				writeJSONErr(w, http.StatusForbidden, "support role is read-only")
				return
			}
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			}
			// role/is_active/auth_epoch are re-read inside VerifyAPIKey in the
			// same joined query, so a demoted or deactivated owner is already
			// denied above; no second round trip here.
			ctx := context.WithValue(r.Context(), apiCallerKey, &APICaller{UserID: uid, KeyID: keyID, Role: role, Scopes: parseScopes(scopes)})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// CallerFromContext returns the API caller or nil.
func CallerFromContext(ctx context.Context) *APICaller {
	v, _ := ctx.Value(apiCallerKey).(*APICaller)
	return v
}

// ContextWithAPICaller attaches an APICaller (used by tests and any handler that
// needs to synthesize a caller). Production requests get theirs from APIKeyAuth.
func ContextWithAPICaller(ctx context.Context, c *APICaller) context.Context {
	return context.WithValue(ctx, apiCallerKey, c)
}

// parseScopes splits the stored comma-separated scope list, trimming blanks.
func parseScopes(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// RequireScope enforces that the API key carries at least one of the given
// scopes (security review API-01: scopes were stored but never enforced).
// Must sit behind APIKeyAuth. A key with no scopes is denied.
func RequireScope(want ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !CallerFromContext(r.Context()).HasScope(want...) {
				writeJSONErr(w, http.StatusForbidden, "api key missing required scope")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireCustomerResourceScope gates resources open to both admin and
// customer keys (services, routes). Admin keys need the resource scope.
// Customer-issued keys (owner role "client") carry client:read/client:write
// instead: safe methods need either, mutations need client:write. The
// handlers still confine a client caller to its own rows.
func RequireCustomerResourceScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c := CallerFromContext(r.Context())
			ok := c.HasScope(scope)
			// client:* is honoured only for client-owned keys so it can never
			// widen what an admin key reaches.
			if !ok && c != nil && c.Role == "client" {
				if safeMethod(r.Method) {
					ok = c.HasScope("client:read", "client:write")
				} else {
					ok = c.HasScope("client:write")
				}
			}
			if !ok {
				writeJSONErr(w, http.StatusForbidden, "api key missing required scope")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// RequireAdminScope gates admin-domain resources (clients, plans,
// provisioning): safe methods need admin:read or admin:write, mutations need
// admin:write.
func RequireAdminScope() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c := CallerFromContext(r.Context())
			var ok bool
			if safeMethod(r.Method) {
				ok = c.HasScope("admin:read", "admin:write")
			} else {
				ok = c.HasScope("admin:write")
			}
			if !ok {
				writeJSONErr(w, http.StatusForbidden, "api key missing required scope")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireUnrestrictedAPIOwner gates global-infra API routes on WHO OWNS the key,
// not just its scope strings: a tenant-limited owner (users.is_restricted or a
// reseller binding) must never reach shared infra even with admin:write.
// The owner is re-read per request so flipping is_restricted takes effect at
// once; any DB/lookup failure denies (fail closed). Must sit behind APIKeyAuth.
func RequireUnrestrictedAPIOwner(db func() *sql.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c := CallerFromContext(r.Context())
			if c == nil {
				writeJSONErr(w, http.StatusForbidden, "global admin scope required")
				return
			}
			// super_admin and machine (api) keys are platform-wide by design.
			if c.Role == "super_admin" || c.Role == "api" {
				next.ServeHTTP(w, r)
				return
			}
			d := db()
			if d == nil {
				writeJSONErr(w, http.StatusServiceUnavailable, "db not ready")
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			defer cancel()
			var restricted bool
			var resellerID sql.NullInt64
			if err := d.QueryRowContext(ctx,
				"SELECT COALESCE(is_restricted, 0), reseller_id FROM users WHERE id = ?", c.UserID,
			).Scan(&restricted, &resellerID); err != nil {
				writeJSONErr(w, http.StatusForbidden, "global admin scope required")
				return
			}
			if restricted || (resellerID.Valid && resellerID.Int64 != 0) {
				writeJSONErr(w, http.StatusForbidden, "global admin scope required")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func writeJSONErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{msg})
}
