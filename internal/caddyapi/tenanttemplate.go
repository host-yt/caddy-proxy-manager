package caddyapi

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// tenantPlaceholderNS is the ALLOW-LIST: the only Caddy replacer namespace a
// route owner may reach. Everything under it is derived from the request the
// node is already serving for that tenant, so it discloses nothing new. Every
// other namespace is node state or another tenant's - {file.*} reads the
// filesystem, {env.*}/{$...} the process environment, {system.*} the host,
// {vars.*} whatever an earlier handler stashed.
const tenantPlaceholderNS = "http.request."

// allowedTenantPlaceholder reports whether Caddy may expand this key for a
// tenant-supplied string.
func allowedTenantPlaceholder(key string) bool {
	return strings.HasPrefix(key, tenantPlaceholderNS) && len(key) > len(tenantPlaceholderNS) &&
		!credentialPlaceholder(key)
}

// credentialPlaceholder reports a key inside the allowed namespace that still
// reads the visitor's credentials. Header and cookie placeholders read the
// ORIGINAL request, so the upstream strip of the portal cookie and the
// External gate bearer would not apply to a copy made through them. Only the
// panel's own cookies (hpg_portal*) count; the tenant's application cookies
// stay usable. The check ignores case, which can only refuse more.
func credentialPlaceholder(key string) bool {
	k := strings.ToLower(key)
	return strings.HasPrefix(k, tenantPlaceholderNS+"cookie."+portalCookieName) ||
		k == tenantPlaceholderNS+"header.cookie" ||
		k == tenantPlaceholderNS+"header.authorization"
}

// phSpan is one `{...}` run Caddy's replacer would treat as a placeholder.
type phSpan struct {
	start int    // index of '{'
	end   int    // index just past the closing '}'
	key   string // name before the ':' default separator
}

// scanPlaceholderSpans finds what Caddy's replacer would expand. It mirrors the
// replacer's own scan: `\{` is an escaped literal, an unterminated `{` is
// literal text, and an inner `{` restarts the run.
func scanPlaceholderSpans(s string) []phSpan {
	var out []phSpan
	for i := 0; i < len(s); i++ {
		if s[i] != '{' {
			continue
		}
		if i > 0 && s[i-1] == '\\' {
			continue
		}
		rel := strings.IndexAny(s[i+1:], "{}")
		if rel < 0 {
			break // no closing brace: the replacer leaves the rest alone
		}
		if s[i+1+rel] == '{' {
			continue // the inner brace opens the real placeholder
		}
		key := s[i+1 : i+1+rel]
		if c := strings.IndexByte(key, ':'); c >= 0 {
			key = key[:c]
		}
		out = append(out, phSpan{start: i, end: i + rel + 2, key: strings.TrimSpace(key)})
		i += rel + 1
	}
	return out
}

// ScreenTenantTemplate rejects the first placeholder in a tenant-supplied
// string that Caddy would expand and the allow-list does not permit. Use it for
// values where a stray `{` is never meaningful (URLs, URIs, header values); a
// free-text or HTML value must go through NeutralizeTenantTemplate instead,
// because CSS braces are legitimate there.
func ScreenTenantTemplate(s string) error {
	for _, sp := range scanPlaceholderSpans(s) {
		if !allowedTenantPlaceholder(sp.key) {
			return fmt.Errorf("placeholder %q is not permitted", "{"+sp.key+"}")
		}
	}
	return nil
}

// NeutralizeTenantTemplate escapes every placeholder the allow-list does not
// permit so Caddy's replacer emits it as literal text. Used for bodies that
// legitimately carry braces (CSS in a custom error page) where rejecting the
// whole document would be wrong.
func NeutralizeTenantTemplate(s string) string {
	spans := scanPlaceholderSpans(s)
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + len(spans))
	prev, escaped := 0, false
	for _, sp := range spans {
		if allowedTenantPlaceholder(sp.key) {
			continue
		}
		b.WriteString(s[prev:sp.start])
		b.WriteByte('\\')
		prev, escaped = sp.start, true
	}
	if !escaped {
		return s
	}
	b.WriteString(s[prev:])
	return b.String()
}

// stripCredentialPlaceholders removes every credential placeholder from s, so
// it expands to nothing instead of the visitor's cookie or bearer.
func stripCredentialPlaceholders(s string) string {
	var b strings.Builder
	prev := 0
	for _, sp := range scanPlaceholderSpans(s) {
		if credentialPlaceholder(sp.key) {
			b.WriteString(s[prev:sp.start])
			prev = sp.end
		}
	}
	if prev == 0 {
		return s
	}
	b.WriteString(s[prev:])
	return b.String()
}

// StripTenantCredentialPlaceholders returns r with every credential
// placeholder removed from the strings TenantTemplateQuarantine screens, and
// the fields it changed. Saving such a value is refused; a row stored before
// that rule keeps serving with the value emptied (a header whose name carried
// one is dropped) instead of being quarantined.
func StripTenantCredentialPlaceholders(r Route) (Route, []string) {
	var changed []string
	strip := func(what string, v *string) {
		if out := stripCredentialPlaceholders(*v); out != *v {
			*v = out
			changed = append(changed, what)
		}
	}
	strip("redirect_url", &r.RedirectURL)
	strip("geo_redirect_url", &r.GeoRedirectURL)
	strip("upstream_host_header", &r.UpstreamHostHeader)
	strip("upstream_sni", &r.UpstreamSNI)
	strip("upstream_path", &r.UpstreamPathPrefix)
	if len(r.Headers) > 0 {
		hdrs := make(map[string]string, len(r.Headers))
		for k, v := range r.Headers {
			if stripCredentialPlaceholders(k) != k {
				changed = append(changed, "custom header "+k)
				continue
			}
			strip("custom header "+k, &v)
			hdrs[k] = v
		}
		r.Headers = hdrs
	}
	if len(r.LocationRules) > 0 {
		rules := append([]LocationRule(nil), r.LocationRules...)
		for i := range rules {
			strip("location "+rules[i].Path+" redirect_url", &rules[i].RedirectURL)
			strip("location "+rules[i].Path+" rewrite_uri", &rules[i].RewriteURI)
		}
		r.LocationRules = rules
	}
	return r, changed
}

// ValidPathMatcher rejects all braces on new writes.
func ValidPathMatcher(path string) bool { return !strings.ContainsAny(path, "{}") }

// Stored paths predate the write check. Only unmatched braces are unambiguously
// literal. Keep quarantining any possible pair, even within a malformed run.
func hasPathPlaceholder(path string) bool {
	_, tail, found := strings.Cut(path, "{")
	return found && strings.Contains(tail, "}")
}

var pathBraceEscaper = strings.NewReplacer("{", "%7B", "}", "%7D")

func literalPathMatchers(paths []string) []string {
	out := make([]string, len(paths))
	for i, path := range paths {
		out[i] = pathBraceEscaper.Replace(path)
	}
	return out
}

// ValidBasicAuthUsername limits new writes to 128 characters and rejects all braces.
func ValidBasicAuthUsername(name string) bool {
	return utf8.RuneCountInString(name) <= 128 && !strings.ContainsAny(name, "{}") &&
		validStoredBasicAuthUsername(name)
}

// Older accounts can contain literal braces or exceed 128 characters on
// SQLite, which does not enforce VARCHAR widths. No placeholder, even a
// request placeholder, may expand in an account name.
func validStoredBasicAuthUsername(name string) bool {
	return strings.TrimSpace(name) != "" && utf8.ValidString(name) &&
		!strings.Contains(name, ":") && strings.IndexFunc(name, unicode.IsControl) < 0 &&
		len(scanPlaceholderSpans(name)) == 0
}

// TenantTemplateQuarantine returns why a route's stored strings cannot be
// emitted, or "" when they are safe.
func TenantTemplateQuarantine(r Route) string {
	if hasPathPlaceholder(r.PathPrefix) {
		return "path_prefix contains braces"
	}
	if r.SSOProviderURL != "" && !r.SSOStrictMode {
		for _, path := range r.SSOPaths {
			if hasPathPlaceholder(path) {
				return "sso_paths contains braces"
			}
		}
	}
	if r.PortalProtect {
		for _, path := range r.PortalPublicPaths {
			if hasPathPlaceholder(path) {
				return "portal_public_paths contains braces"
			}
		}
	}
	// Only the active account source can affect provisioning.
	if len(r.BasicAuthUsers) == 0 && r.BasicAuthBcrypt != "" && !validStoredBasicAuthUsername(r.BasicAuthUser) {
		return "invalid basic auth username"
	}
	for _, u := range r.BasicAuthUsers {
		if !validStoredBasicAuthUsername(u.Username) {
			return "invalid basic auth username"
		}
	}
	check := func(what, v string) string {
		if err := ScreenTenantTemplate(v); err != nil {
			return what + ": " + err.Error()
		}
		return ""
	}
	for _, c := range []struct{ what, v string }{
		{"redirect_url", r.RedirectURL},
		{"geo_redirect_url", r.GeoRedirectURL},
		{"upstream_host_header", r.UpstreamHostHeader},
		{"upstream_sni", r.UpstreamSNI},
		{"upstream_path", r.UpstreamPathPrefix},
	} {
		if reason := check(c.what, c.v); reason != "" {
			return reason
		}
	}
	for k, v := range r.Headers {
		if reason := check("custom header "+k, k+": "+v); reason != "" {
			return reason
		}
	}
	for _, rule := range r.LocationRules {
		if r.Kind != "redirect" && hasPathPlaceholder(rule.Path) {
			return "location path contains braces"
		}
		for _, c := range []struct{ what, v string }{
			{"location " + rule.Path + " redirect_url", rule.RedirectURL},
			{"location " + rule.Path + " rewrite_uri", rule.RewriteURI},
		} {
			if reason := check(c.what, c.v); reason != "" {
				return reason
			}
		}
	}
	if err := ScreenTenantRateKey(r.RateLimitKey); err != nil {
		return "rate_key: " + err.Error()
	}
	return ""
}

// ScreenTenantRateKey is the rate-limit key policy for BOTH write and emission.
// The key is a placeholder by design (the host editor offers
// {http.request.header.X-API-Key}), so the allow-list would break a documented
// feature; only the node-state providers are refused.
func ScreenTenantRateKey(s string) error { return ScreenReplacerValue(s) }
