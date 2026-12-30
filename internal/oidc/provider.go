// Package oidc wraps coreos/go-oidc with a settings-backed config that
// the admin can change at runtime. Designed for Authentik but works
// with any OIDC-compliant IdP.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	goOIDC "github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

// Config is what we persist in the `settings` table.
type Config struct {
	Enabled       bool
	ProviderName  string // display label, e.g. "Authentik"
	Issuer        string // e.g. https://authentik.example.com/application/o/hostyt/
	ClientID      string
	ClientSecret  string `json:"-"` // decrypted
	RedirectURL   string // e.g. https://panel.example.com/auth/oidc/callback
	DefaultRole   string // role assigned to auto-provisioned users
	AutoProvision bool   // create local user on first login
	Scopes        string // space-separated; empty => "openid email profile"
	// AllowUnverifiedEmail bypasses the email_verified ID-token claim
	// check. ONLY enable when the IdP guarantees email ownership some
	// other way (e.g. corporate Authentik tied to AD/LDAP — emails are
	// authoritative, IdP just doesn't bother emitting the claim).
	AllowUnverifiedEmail bool
	// LoginID binds start, token exchange and successful sign-in to the same settings.
	LoginID string `json:"-"`
}

// Service caches the parsed OIDC provider and OAuth client per configuration
// to avoid re-fetching the discovery document on every login.
type Service struct {
	DB    *sql.DB
	State *installstate.Manager

	mu        sync.Mutex
	provider  *goOIDC.Provider
	oauthCfg  *oauth2.Config
	loadedCfg Config
	cacheTime time.Time
}

// CurrentConfig loads (or returns cached) settings + provider.
// Refreshes cache when login settings change or after 5 minutes.
func (s *Service) currentConfig(ctx context.Context) (Config, *oauth2.Config, *goOIDC.Provider, error) {
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return cfg, nil, nil, err
	}
	if !cfg.Enabled || cfg.Issuer == "" || cfg.ClientID == "" {
		return cfg, nil, nil, errors.New("oidc not configured")
	}
	// Fast path: serve a warm cache under the lock, then release it. We must
	// NOT hold s.mu across the discovery fetch below - a slow/hung IdP would
	// otherwise serialize every concurrent login behind one mutex for the full
	// SafeHTTPClient timeout.
	s.mu.Lock()
	if s.loadedCfg == cfg && time.Since(s.cacheTime) < 5*time.Minute && s.provider != nil {
		oc, p := s.oauthCfg, s.provider
		s.mu.Unlock()
		return cfg, oc, p, nil
	}
	s.mu.Unlock()

	// SSRF guard: refuse to fetch discovery from RFC1918 / loopback /
	// link-local hosts. Admin-set free text would otherwise let a malicious
	// admin (or compromised account) point the discovery fetch at
	// http://10.66.0.1:2019/config/ to probe the WG-only Caddy admin API.
	if err := validateIssuer(cfg.Issuer); err != nil {
		return cfg, nil, nil, err
	}
	// Discovery + JWKS fetch (the provider keeps this client). Done WITHOUT the lock.
	discoCtx := goOIDC.ClientContext(ctx, httpClient())
	p, err := goOIDC.NewProvider(discoCtx, cfg.Issuer)
	if err != nil {
		return cfg, nil, nil, fmt.Errorf("oidc discover: %w", err)
	}
	oc := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURL:  cfg.RedirectURL,
		Endpoint:     p.Endpoint(),
		Scopes:       resolveScopes(cfg.Scopes),
	}
	// The next reader checks the full configuration even if another replica
	// changed settings while discovery was in flight.
	s.mu.Lock()
	s.provider = p
	s.oauthCfg = oc
	s.loadedCfg = cfg
	s.cacheTime = time.Now()
	s.mu.Unlock()
	return cfg, oc, p, nil
}

// validateIssuer re-checks the stored issuer on every load: legacy rows or
// direct DB writes must not get a cleartext (MITM-able) discovery/JWKS fetch.
func validateIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil {
		return fmt.Errorf("oidc issuer not a URL: %w", err)
	}
	if u.Scheme != "https" {
		return errors.New("oidc issuer rejected: must use https")
	}
	if err := security.ValidateOutboundURL(u); err != nil {
		return fmt.Errorf("oidc issuer rejected: %w", err)
	}
	return nil
}

// maxResponseBytes caps decoded discovery / JWKS / token responses; go-oidc
// reads them with an unbounded io.ReadAll.
const maxResponseBytes = 1 << 20

// httpClient is SafeHTTPClient for every IdP call: https only (including the
// discovered token_endpoint / jwks_uri and each redirect hop) and bodies
// capped after gzip decoding.
func httpClient() *http.Client {
	c := security.SafeHTTPClient(10 * time.Second)
	c.Transport = oidcTransport{c.Transport}
	return c
}

type oidcTransport struct{ next http.RoundTripper }

func (t oidcTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, fmt.Errorf("oidc: refusing %s request to %s: https required", req.URL.Scheme, req.URL.Host)
	}
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = http.MaxBytesReader(nil, resp.Body, maxResponseBytes)
	return resp, nil
}

// CurrentConfigForUI returns the loaded (or stored) config without
// triggering discovery — used by Settings page to render form values.
func (s *Service) CurrentConfigForUI(ctx context.Context) (Config, error) {
	return s.loadConfig(ctx)
}

// AuthURL returns the redirect URL for the IdP, plus state/nonce/verifier
// tokens that the caller stores in a short-lived cookie / Redis ticket.
// PKCE (S256) is always used — recommended by RFC 9700 even for
// confidential clients.
func (s *Service) AuthURL(ctx context.Context) (url, state, nonce, verifier string, cfg Config, err error) {
	cfg, oc, _, err := s.currentConfig(ctx)
	if err != nil {
		return "", "", "", "", cfg, err
	}
	state, err = randID(16)
	if err != nil {
		return "", "", "", "", cfg, err
	}
	nonce, err = randID(16)
	if err != nil {
		return "", "", "", "", cfg, err
	}
	verifier = oauth2.GenerateVerifier()
	url = oc.AuthCodeURL(state,
		oauth2.AccessTypeOnline,
		goOIDC.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
	)
	return url, state, nonce, verifier, cfg, nil
}

// UserInfo is the minimal claim set we consume.
type UserInfo struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Issuer        string
}

// Exchange completes the OIDC flow: exchanges code for tokens (with PKCE
// verifier), verifies the ID token signature + nonce, returns user info.
func (s *Service) Exchange(ctx context.Context, code, expectedNonce, verifier, startID string) (UserInfo, Config, error) {
	cfg, oc, p, err := s.currentConfig(ctx)
	if err != nil {
		return UserInfo{}, Config{}, err
	}
	// Older replicas issued state without an ID. Those logins cannot verify settings.
	if startID != "" && startID != cfg.LoginID {
		return UserInfo{}, Config{}, errors.New("OIDC settings changed, please sign in again")
	}
	info, err := exchange(ctx, oc, p, code, expectedNonce, verifier)
	return info, cfg, err
}

func exchange(ctx context.Context, oc *oauth2.Config, p *goOIDC.Provider, code, expectedNonce, verifier string) (UserInfo, error) {
	// The discovered token_endpoint may differ from the issuer host, so the
	// POST carrying the client secret goes through the same SSRF + https guard.
	tokCtx := goOIDC.ClientContext(ctx, httpClient())
	var opts []oauth2.AuthCodeOption
	if verifier != "" {
		opts = append(opts, oauth2.VerifierOption(verifier))
	}
	tok, err := oc.Exchange(tokCtx, code, opts...)
	if err != nil {
		return UserInfo{}, fmt.Errorf("oauth exchange: %w", err)
	}
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok {
		return UserInfo{}, errors.New("no id_token in response")
	}
	idv := p.Verifier(&goOIDC.Config{ClientID: oc.ClientID})
	idToken, err := idv.Verify(ctx, rawIDToken)
	if err != nil {
		return UserInfo{}, fmt.Errorf("id token verify: %w", err)
	}
	if expectedNonce != "" && idToken.Nonce != expectedNonce {
		return UserInfo{}, errors.New("nonce mismatch")
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
		PreferredUser string `json:"preferred_username"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return UserInfo{}, err
	}
	if claims.Email == "" {
		return UserInfo{}, errors.New("email claim missing — request the email scope on your IdP")
	}
	name := claims.Name
	if name == "" {
		name = claims.PreferredUser
	}
	return UserInfo{
		Subject:       idToken.Subject,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		Name:          name,
		Issuer:        idToken.Issuer,
	}, nil
}

// loadConfig reads OIDC settings from the `settings` table.
func (s *Service) loadConfig(ctx context.Context) (Config, error) {
	if s.DB == nil {
		return Config{ProviderName: "OIDC", DefaultRole: "support"}, nil
	}
	return s.ConfigFrom(ctx, s.DB)
}

// ErrSecretUnavailable prevents an unreadable secret from becoming a public client.
var ErrSecretUnavailable = errors.New("OIDC client secret unavailable")

// ConfigFrom reads the same configuration inside login-method and settings transactions.
func (s *Service) ConfigFrom(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) (Config, error) {
	c := Config{ProviderName: "OIDC", DefaultRole: "support"}
	var storedSecret string
	rows, err := db.QueryContext(ctx,
		"SELECT `key`, value, is_encrypted FROM settings WHERE `key` LIKE 'oidc.%'")
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		var enc bool
		if err := rows.Scan(&k, &v, &enc); err != nil {
			return Config{}, err
		}
		if k == "oidc.client_secret" && v != "" {
			storedSecret = strconv.FormatBool(enc) + ":" + v
		}
		if enc && v != "" {
			if s.State == nil {
				return Config{}, ErrSecretUnavailable
			}
			v, err = s.State.Decrypt(v)
			if err != nil {
				return Config{}, ErrSecretUnavailable
			}
		}
		switch k {
		case "oidc.enabled":
			c.Enabled = v == "1"
		case "oidc.provider_name":
			if v != "" {
				c.ProviderName = v
			}
		case "oidc.issuer":
			c.Issuer = v
		case "oidc.client_id":
			c.ClientID = v
		case "oidc.client_secret":
			c.ClientSecret = v
		case "oidc.redirect_url":
			c.RedirectURL = v
		case "oidc.default_role":
			if v != "" {
				c.DefaultRole = v
			}
		case "oidc.auto_provision":
			c.AutoProvision = v == "1"
		case "oidc.scopes":
			c.Scopes = v
		case "oidc.allow_unverified_email":
			c.AllowUnverifiedEmail = v == "1"
		}
	}
	if err := rows.Err(); err != nil {
		return Config{}, err
	}
	c.Issuer = strings.TrimRight(c.Issuer, " \t\r\n")
	// The display label and spelling of default scopes do not affect authentication.
	login := c
	login.ProviderName = ""
	login.Scopes = strings.Join(resolveScopes(c.Scopes), " ")
	data, err := json.Marshal(login)
	if err != nil {
		return Config{}, err
	}
	// JSON excludes the decrypted secret. Bind the stored envelope separately
	// so replacing it still requires a new successful sign-in.
	sum := sha256.Sum256(append(data, storedSecret...))
	c.LoginID = base64.RawURLEncoding.EncodeToString(sum[:])
	return c, nil
}

// resolveScopes returns the configured scope list or a sane default.
func resolveScopes(s string) []string {
	if strings.TrimSpace(s) == "" {
		return []string{goOIDC.ScopeOpenID, "email", "profile"}
	}
	fields := strings.Fields(s)
	hasOpenID := false
	for _, f := range fields {
		if strings.EqualFold(f, "openid") {
			hasOpenID = true
			break
		}
	}
	if !hasOpenID {
		fields = append([]string{goOIDC.ScopeOpenID}, fields...)
	}
	return fields
}

// DiscoveryProbe holds the endpoint URLs advertised by an OIDC issuer.
type DiscoveryProbe struct {
	Issuer        string `json:"issuer"`
	AuthEndpoint  string `json:"authorization_endpoint"`
	TokenEndpoint string `json:"token_endpoint"`
	JWKSURI       string `json:"jwks_uri"`
	UserInfoURL   string `json:"userinfo_endpoint,omitempty"`
}

// TestDiscovery checks discovery metadata and signing keys before enabling
// SSO-only mode or reporting success in Settings. It does not exchange tokens.
func (s *Service) TestDiscovery(ctx context.Context, issuer string) (DiscoveryProbe, error) {
	return probeDiscovery(ctx, issuer, httpClient())
}

func probeDiscovery(ctx context.Context, issuer string, client *http.Client) (DiscoveryProbe, error) {
	var p DiscoveryProbe
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		return p, errors.New("issuer is empty")
	}
	if err := validateIssuer(issuer); err != nil {
		return p, err
	}
	prov, err := goOIDC.NewProvider(goOIDC.ClientContext(ctx, client), issuer)
	if err != nil {
		return p, fmt.Errorf("discovery failed: %w", err)
	}
	if err := prov.Claims(&p); err != nil {
		return p, fmt.Errorf("decode discovery claims: %w", err)
	}
	if p.AuthEndpoint == "" || p.TokenEndpoint == "" || p.JWKSURI == "" {
		return p, errors.New("discovery missing required endpoint(s)")
	}
	for _, ep := range []struct {
		name, raw  string
		serverSide bool
	}{
		{"authorization_endpoint", p.AuthEndpoint, false},
		{"token_endpoint", p.TokenEndpoint, true},
		{"jwks_uri", p.JWKSURI, true},
	} {
		u, err := url.Parse(ep.raw)
		if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
			return p, fmt.Errorf("invalid HTTPS URL for %s", ep.name)
		}
		if port := u.Port(); port != "" {
			if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
				return p, fmt.Errorf("invalid port for %s", ep.name)
			}
		}
		if err := security.ValidateOutboundURL(u); err != nil {
			return p, fmt.Errorf("%s rejected: %w", ep.name, err)
		}
		// The browser follows the authorization redirect. The panel must
		// be able to dial both other hosts under SafeHTTPClient's IP rules.
		if ep.serverSide {
			if err := security.ValidateOutboundHost(ctx, u.Hostname()); err != nil {
				return p, fmt.Errorf("%s rejected: %w", ep.name, err)
			}
		}
	}
	// NewProvider defers fetching keys until the first ID token arrives.
	if err := probeSigningKeys(ctx, client, p.JWKSURI); err != nil {
		return p, fmt.Errorf("jwks_uri: %w", err)
	}
	return p, nil
}

func probeSigningKeys(ctx context.Context, client *http.Client, uri string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	// Read through EOF under oidcTransport's decoded body limit, as go-oidc does.
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var keys jose.JSONWebKeySet
	if err := json.Unmarshal(body, &keys); err != nil {
		return fmt.Errorf("decode signing keys: %w", err)
	}
	for _, key := range keys.Keys {
		if key.Valid() && key.IsPublic() && (key.Use == "" || key.Use == "sig") {
			return nil
		}
	}
	return errors.New("no public signing key")
}

// InvalidateCache clears the in-memory provider cache so the next login
// re-runs discovery. Call after Settings → OIDC save.
func (s *Service) InvalidateCache() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadedCfg = Config{}
	s.provider = nil
	s.oauthCfg = nil
	s.cacheTime = time.Time{}
}

func randID(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
