package middleware

import (
	"crypto/subtle"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// InstallGuard protects state-changing /install/* endpoints while the wizard
// is still active. Behaviour:
//
//   - If INSTALL_TOKEN env var is set, every state-changing request must
//     present a matching `install_token` form field, `X-Install-Token`
//     header, or `hpg_install_token` cookie. Non-matching → 403.
//   - If INSTALL_TOKEN is empty and both peer and Host are direct loopback,
//     the request is allowed (operator did `ssh + port-forward + 127.0.0.1`).
//   - Otherwise (no token, request not loopback) → 403 with instructions.
//   - Cross-origin state-changing requests → 403 (installer CSRF).
//   - Unauthorised reads are served the welcome step only.
//
// Once the wizard locks itself (`installed=true`), `installRedirectMiddleware`
// in server.go redirects /install/* to /auth/login, so this guard is moot.
func InstallGuard(installed func() bool, expectedToken string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if installed() {
				// Wizard is locked. Inert reads may pass, but any
				// state-changing request after install is a re-entry attempt
				// (POST /install/admin would mint a rogue super_admin,
				// /install/db would repoint the DB, /install/caddy would
				// register a rogue node) - refuse it. Defense-in-depth with
				// the per-handler IsInstalled checks.
				switch r.Method {
				case http.MethodGet, http.MethodHead, http.MethodOptions:
					next.ServeHTTP(w, r)
				default:
					http.NotFound(w, r)
				}
				return
			}
			// Later steps render saved setup state (admin email, DB/SMTP/Caddy
			// endpoints): an unauthorised reader only gets the welcome page,
			// which is where the install token is entered.
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				if !installAuthorized(r, expectedToken) {
					r = r.Clone(r.Context())
					r.URL.RawQuery = "step=welcome" // installstate.StepWelcome
				}
				next.ServeHTTP(w, r)
				return
			}
			// Installer writes skip the session CSRF check (no session yet),
			// and token-free loopback mode authorises by network position
			// alone - which a cross-site form in the operator's browser
			// inherits. Refuse cross-origin writes before any side effect.
			if err := installCrossOrigin.Check(r); err != nil {
				http.Error(w, "cross-origin install request refused", http.StatusForbidden)
				return
			}
			if installAuthorized(r, expectedToken) {
				next.ServeHTTP(w, r)
				return
			}
			if expectedToken != "" {
				http.Error(w, "install token required (set INSTALL_TOKEN env, then submit it in the form)", http.StatusForbidden)
				return
			}
			http.Error(w,
				"installer is closed to non-loopback (or proxied) requests until INSTALL_TOKEN is set. "+
					"Either set INSTALL_TOKEN in the panel env and pass it as the install_token field, "+
					"or run the wizard from a direct loopback address (e.g. SSH port-forward, no proxy).",
				http.StatusForbidden)
		})
	}
}

var installCrossOrigin = http.NewCrossOriginProtection()

// installAuthorized: the INSTALL_TOKEN when one is set, otherwise a direct
// loopback client. Loopback RemoteAddr only means "local operator" when the
// request did NOT arrive through a proxy: if the panel co-resides with the
// fronting proxy and APP_TRUSTED_PROXIES is unset, every proxied request also
// presents RemoteAddr=127.0.0.1. Forwarded headers betray that.
func installAuthorized(r *http.Request, expectedToken string) bool {
	if expectedToken != "" {
		return installTokenOK(r, expectedToken)
	}
	peer := net.ParseIP(stripPort(r.RemoteAddr))
	return peer != nil && peer.IsLoopback() && loopbackHost(r.Host) && !viaProxy(r)
}

func installTokenOK(r *http.Request, expected string) bool {
	// Query-param channel dropped: query strings land in Caddy access logs
	// and browser history. Header/form/cookie cover the real flows.
	got := r.Header.Get("X-Install-Token")
	if got == "" {
		_ = r.ParseForm()
		got = r.FormValue("install_token")
	}
	if got == "" {
		// Cookie set by the wizard welcome form once the operator pastes
		// INSTALL_TOKEN once. Cleared automatically when the wizard locks.
		if c, err := r.Cookie("hpg_install_token"); err == nil {
			got = c.Value
		}
	}
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

// viaProxy reports whether the request carries forwarding headers, i.e. it
// reached us through a reverse proxy. Used to refuse the loopback install
// bypass when RemoteAddr is only loopback because a co-resident proxy
// terminated the real (possibly external) client.
func viaProxy(r *http.Request) bool {
	return len(r.Header.Values("X-Forwarded-For")) > 0 ||
		len(r.Header.Values("X-Forwarded-Host")) > 0 ||
		len(r.Header.Values("X-Real-IP")) > 0 ||
		len(r.Header.Values("Forwarded")) > 0 ||
		len(r.Header.Values("X-Forwarded-Proto")) > 0 ||
		len(r.Header.Values("True-Client-IP")) > 0 ||
		len(r.Header.Values("CF-Connecting-IP")) > 0
}

// InstallTransportGuard refuses the not-yet-installed wizard (pages included,
// so nothing is typed in) unless the browser reached it over TLS or through
// its own loopback (SSH port-forward). allowPlaintext is the explicit opt-out.
func InstallTransportGuard(installed func() bool, allowPlaintext bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if allowPlaintext || installed() || installTransportSecure(r) {
				next.ServeHTTP(w, r)
				return
			}
			http.Error(w,
				"the install wizard is not served over plain HTTP to a remote address: the install token and "+
					"the first admin password would cross the network in cleartext. Open it through an SSH "+
					"port-forward (ssh -L 8080:127.0.0.1:8080 <server>, then http://127.0.0.1:8080/install) or "+
					"over HTTPS. To accept the risk anyway set INSTALL_ALLOW_PLAINTEXT=1.",
				http.StatusForbidden)
		})
	}
}

// installTransportSecure: TLS here or at a fronting proxy, or a loopback Host
// (the browser talked to its own machine). A spoofed header only affects the
// spoofer's own request, which is not what this guards.
func installTransportSecure(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") || loopbackHost(r.Host)
}

func loopbackHost(host string) bool {
	bracketed := strings.HasPrefix(host, "[")
	if h, port, err := net.SplitHostPort(host); err == nil {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
		host = h
	} else if bracketed && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if bracketed && !strings.Contains(host, ":") {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
