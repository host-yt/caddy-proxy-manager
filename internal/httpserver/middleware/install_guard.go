package middleware

import (
	"crypto/subtle"
	"net"
	"net/http"
	"strings"
)

// InstallGuard protects state-changing /install/* endpoints while the wizard
// is still active. Behaviour:
//
//   - If INSTALL_TOKEN env var is set, every state-changing request must
//     present a matching `install_token` form field, `X-Install-Token`
//     header, or `hpg_install_token` cookie. Non-matching → 403.
//   - If INSTALL_TOKEN is empty *and* the request RemoteAddr is loopback,
//     the request is allowed (operator did `ssh + port-forward + 127.0.0.1`).
//   - Otherwise (no token, request not loopback) → 403 with instructions.
//
// Once the wizard locks itself, state-changing requests return 404.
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
			// The wizard handler checks authorization for populated pages.
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				next.ServeHTTP(w, r)
				return
			}
			if InstallAuthorized(r, expectedToken) {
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

// InstallAuthorized reports whether the request is authorized to access setup data.
func InstallAuthorized(r *http.Request, expectedToken string) bool {
	if expectedToken == "" {
		// A proxy on the same host can also present a loopback RemoteAddr.
		return isLoopback(r.RemoteAddr) && !viaProxy(r)
	}

	// Never accept tokens in query strings, which land in access logs and
	// browser history. Only writes need the form body credential channel.
	got := r.Header.Get("X-Install-Token")
	if got == "" && r.Method == http.MethodPost {
		got = r.PostFormValue("install_token")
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
	return subtle.ConstantTimeCompare([]byte(got), []byte(expectedToken)) == 1
}

// viaProxy reports whether the request carries forwarding headers, i.e. it
// reached us through a reverse proxy. Used to refuse the loopback install
// bypass when RemoteAddr is only loopback because a co-resident proxy
// terminated the real (possibly external) client.
func viaProxy(r *http.Request) bool {
	return r.Header.Get("X-Forwarded-For") != "" ||
		r.Header.Get("X-Real-IP") != "" ||
		r.Header.Get("Forwarded") != ""
}

func isLoopback(remote string) bool {
	host := remote
	if i := strings.LastIndexByte(host, ':'); i > 0 {
		host = host[:i]
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	if ip == nil {
		return host == "localhost"
	}
	return ip.IsLoopback()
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
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return true
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
