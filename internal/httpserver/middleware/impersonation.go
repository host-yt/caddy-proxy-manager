package middleware

import "net/http"

// BlockImpersonatedWrites keeps an impersonator from leaving behind credentials
// (API keys, second factors, linked logins) that outlive the impersonation.
func BlockImpersonatedWrites(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sess := SessionFromContext(r.Context()); sess != nil && sess.IsImpersonating() &&
			r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "not allowed while impersonating", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
