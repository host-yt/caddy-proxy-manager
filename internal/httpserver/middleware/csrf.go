package middleware

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
)

// ParseAuthForm enforces the public form limit at the first parse, even
// when a signed-in visitor goes through VerifyCSRF before the handler.
func ParseAuthForm(w http.ResponseWriter, r *http.Request) bool {
	const limit = 64 << 10
	if r.ContentLength > limit {
		http.Error(w, "Form too large.", http.StatusRequestEntityTooLarge)
		return false
	}
	return parseLimitedForm(w, r, limit)
}

// ParseForm can populate a partial PostForm and return nil on a later call.
// Reject the first error before any handler can act on that partial selection.
func parseLimitedForm(w http.ResponseWriter, r *http.Request, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "Form too large.", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "Invalid form.", http.StatusBadRequest)
		}
		return false
	}
	return true
}

// VerifyCSRF enforces a per-session CSRF token on state-changing requests.
//
// Skips:
//   - GET, HEAD, OPTIONS, TRACE
//   - Requests with no session (unauthenticated)
//   - Install wizard POSTs (bootstrapping before sessions exist)
//   - /api/* endpoints (use bearer-token auth, no cookie)
//
// Cookie-authed POST/PUT/DELETE (including application/json) MUST send
// X-CSRF-Token or csrf_token matching session.CSRFToken. JSON content-
// type is no longer an exemption - fetch() with credentials:include can
// post JSON cross-origin without preflight when the body is a SimpleType.
func VerifyCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/install/") || strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		// No session yet. Login enforces its own double-submit token
		// (AuthHandlers.verifyLoginCSRF).
		if r.URL.Path == "/auth/login" || r.URL.Path == "/auth/forgot" || r.URL.Path == "/auth/verify" || strings.HasPrefix(r.URL.Path, "/auth/reset") {
			next.ServeHTTP(w, r)
			return
		}
		// Built-in portal endpoints run on the protected host, not the panel
		// origin, so there is no panel session/CSRF token to present. The
		// portal enforces its OWN double-submit CSRF token on login/2FA POSTs
		// (see PortalHandlers.verifyPortalCSRF) plus SameSite=Lax + lockout.
		if strings.HasPrefix(r.URL.Path, "/hpg-portal/") {
			next.ServeHTTP(w, r)
			return
		}

		sess := SessionFromContext(r.Context())
		if sess == nil {
			next.ServeHTTP(w, r)
			return
		}
		switch r.URL.Path {
		case "/auth/register", "/auth/2fa", "/auth/2fa/send", "/auth/sms-otp", "/auth/email-otp", "/app/account/portal-password":
			if !ParseAuthForm(w, r) {
				return
			}
		default:
			if !parseLimitedForm(w, r, 8<<20) {
				return
			}
		}

		got := r.Header.Get("X-CSRF-Token")
		if got == "" {
			got = r.FormValue("csrf_token")
		}
		// Constant-time compare keeps timing oracles from leaking partial token bytes.
		if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRFToken)) != 1 {
			// A different tab can sign in while the authenticator is open.
			// Only a same-origin passkey fetch may learn the current token.
			// Reject this POST before the single-use ticket is consumed.
			if got == "" && r.Method == http.MethodPost && r.Header.Get("Sec-Fetch-Site") == "same-origin" &&
				(r.URL.Path == "/auth/passkey/login/begin" || r.URL.Path == "/auth/passkey/login/finish") {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-CSRF-Token", sess.CSRFToken)
			}
			http.Error(w, "CSRF token mismatch", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RejectCrossSite refuses state-changing requests that the browser marks as
// sent from another origin (Sec-Fetch-Site other than same-origin or none).
// It covers the pre-session /auth forms, where no session CSRF token exists
// yet: a sibling subdomain is same-site, so SameSite cookies alone do not stop
// it from planting its own login or 2FA proofs and posting them. Requests
// without the header (scripts, old browsers) pass unchanged.
func RejectCrossSite(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" && s != "none" {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
