// Package caddyapi is a thin client for Caddy's Admin API (default :2019).
//
// We use Caddy's JSON config + Admin API (not Caddyfile) because:
//   - Adding/removing one route is a PATCH, no full reload.
//   - Atomic config swap; no template rendering on app side.
//   - Reference: https://caddyserver.com/docs/api
//
// Source of truth lives in MariaDB. This client only writes to a node.
// "Resync node" rebuilds the entire node config from DB and POSTs /load.
package caddyapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type Client struct {
	base string
	hc   *http.Client
	// auth is the bearer token sent with every request. Empty for a node whose
	// admin API is reached directly (the historical topology, where the only
	// gate is who can route to the port). Set when the node is fronted by its
	// node-agent's admin proxy, which authenticates the panel before touching
	// Caddy - see NewAuthed.
	auth string
	// blocked, when set, makes every call fail without touching the network.
	// A control-plane client that cannot authenticate must not fall back to
	// talking to the node anyway - see NewBlocked.
	blocked error
}

// NewBlocked returns a client that refuses every call with reason. Used when
// the panel cannot establish authenticated transport to a node: the push fails
// closed instead of silently degrading to an unauthenticated connection.
func NewBlocked(adminURL string, reason error) *Client {
	c := New(adminURL)
	if reason == nil {
		reason = errors.New("caddy admin transport unavailable")
	}
	c.blocked = reason
	return c
}

// BlockedReason returns the local transport error that prevents any request,
// or nil if the client can attempt to contact the node.
func (c *Client) BlockedReason() error { return c.blocked }

func New(adminURL string) *Client {
	base, hc := AdminHTTPClient(adminURL, 10*time.Second)
	return &Client{base: base, hc: hc}
}

// AdminSocketPath returns the filesystem socket an admin URL addresses, or ""
// when it addresses a TCP endpoint. Accepted forms: "unix:///run/x.sock" and
// "unix:/run/x.sock".
func AdminSocketPath(adminURL string) string {
	s := strings.TrimSpace(adminURL)
	l := strings.ToLower(s)
	for _, p := range []string{"unix://", "unix:"} {
		if strings.HasPrefix(l, p) {
			return s[len(p):]
		}
	}
	return ""
}

// AdminHTTPClient resolves one admin endpoint into the base URL to prefix onto
// admin paths and the client that reaches it.
//
// A socket endpoint has no host and no port, so it cannot be named by any
// address a proxy upstream could carry; the placeholder host below is never
// resolved because the transport dials the socket path directly.
func AdminHTTPClient(adminURL string, timeout time.Duration) (string, *http.Client) {
	if sock := AdminSocketPath(adminURL); sock != "" {
		return "http://caddy-admin.invalid", &http.Client{
			Timeout:       timeout,
			CheckRedirect: refuseRedirect,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", sock)
				},
			},
		}
	}
	return strings.TrimRight(strings.TrimSpace(adminURL), "/"), &http.Client{Timeout: timeout, CheckRedirect: refuseRedirect}
}

// refuseRedirect fails any admin request answered with a redirect. Neither
// Caddy's admin API nor the node-agent proxy redirects, so a 3xx can only be a
// node steering the panel at another endpoint - e.g. an unauthenticated admin
// API on the panel's own network, whose config the cache-purge fallback would
// then read and PATCH back to the node.
func refuseRedirect(req *http.Request, _ []*http.Request) error {
	return fmt.Errorf("caddy admin API redirected to %s: refused", req.URL.Redacted())
}

// NewAuthed returns a client that authenticates to a node-agent admin proxy
// with the per-node key the panel issued at join time. An empty token yields
// the same client New would.
func NewAuthed(adminURL, token string) *Client {
	c := New(adminURL)
	c.auth = token
	return c
}

// ErrConfigRejected marks an HTTP 400 response to a config load. A storage
// module that cannot reach its server answers 400 too but is left out: it says
// nothing about the routes, and WAF isolation must not probe or quarantine on it.
var ErrConfigRejected = errors.New("caddy POST /load: 400")

// Load replaces the full Caddy config atomically.
// POST {base}/load with application/json body.
func (c *Client) Load(ctx context.Context, config any) error {
	body, err := json.Marshal(config)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	return c.do(ctx, http.MethodPost, "/load", bytes.NewReader(body), "application/json")
}

// PatchPath applies a partial update at a JSON config path.
// path example: "/config/apps/http/servers/srv0/routes/0"
func (c *Client) PatchPath(ctx context.Context, path string, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal patch: %w", err)
	}
	return c.do(ctx, http.MethodPatch, path, bytes.NewReader(raw), "application/json")
}

// Delete removes a node at a JSON config path.
func (c *Client) Delete(ctx context.Context, path string) error {
	return c.do(ctx, http.MethodDelete, path, nil, "")
}

// routesArrayPath is the Caddy config path to the per-node route array
// (single server "srv0", matching BuildNodeConfig).
const routesArrayPath = "/config/apps/http/servers/srv0/routes"

// idPath returns the @id alias path for a route object. caddyID must be the
// full "route_<id>" tag emitted by BuildRoute, not the bare numeric id.
func idPath(caddyID string) string { return "/id/" + caddyID }

// AddRoute appends one route object to the server's route array.
// POST /config/.../routes appends to the array (caddyserver.com/docs/api).
// Use only when the route is known absent; callers fall back to ReplaceRoute
// or a full Load.
func (c *Client) AddRoute(ctx context.Context, route any) error {
	body, err := json.Marshal(route)
	if err != nil {
		return fmt.Errorf("marshal route: %w", err)
	}
	return c.do(ctx, http.MethodPost, routesArrayPath, bytes.NewReader(body), "application/json")
}

// ReplaceRoute replaces the route tagged @id=caddyID in place.
// PATCH /id/<caddyID> replaces the existing array element, preserving its
// index (match order) - safe for subroute-wrapped handle shapes.
func (c *Client) ReplaceRoute(ctx context.Context, caddyID string, route any) error {
	body, err := json.Marshal(route)
	if err != nil {
		return fmt.Errorf("marshal route: %w", err)
	}
	return c.do(ctx, http.MethodPatch, idPath(caddyID), bytes.NewReader(body), "application/json")
}

// DeleteRoute removes the route tagged @id=caddyID. DELETE /id/<caddyID>.
// A 404 (already gone) is surfaced as an error; callers treat it as success.
func (c *Client) DeleteRoute(ctx context.Context, caddyID string) error {
	return c.do(ctx, http.MethodDelete, idPath(caddyID), nil, "")
}

// PurgeCache flushes the Souin cache on this node.
//
// Two-step strategy:
//  1. Try the Souin admin endpoint (only registers when souin.enable=true,
//     which we deliberately skip - cache-handler v0.16 panics on it).
//  2. Fall back to re-provisioning the cache app via PATCH with a unique
//     cache_name. Different config bytes → Caddy reloads cache-handler →
//     fresh in-memory store = cache effectively flushed.
//
// Returns ErrNotFound only when apps.cache isn't loaded at all.
func (c *Client) PurgeCache(ctx context.Context) error {
	for _, p := range []string{
		"/souin-api/souin/",
		"/souin-api/souin",
		"/souin-api/souin/flush",
		"/souin-api/flush",
	} {
		if err := c.do(ctx, "PURGE", p, nil, ""); err == nil {
			return nil
		} else if !strings.Contains(err.Error(), "404") {
			return err
		}
	}
	body, err := c.GetRaw(ctx, "/config/apps/cache")
	if err != nil {
		return err
	}
	if len(body) == 0 || strings.TrimSpace(string(body)) == "null" {
		return ErrNotFound
	}
	var cfg map[string]any
	if err := json.Unmarshal(body, &cfg); err != nil {
		return fmt.Errorf("cache purge fallback parse: %w", err)
	}
	// cache_name is a label header; toggling it differs the bytes and
	// forces Caddy to re-provision cache-handler (fresh store).
	cfg["cache_name"] = fmt.Sprintf("hpg-%d", time.Now().UnixNano())
	newBody, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPatch, "/config/apps/cache", bytes.NewReader(newBody), "application/json")
}

// CacheAppLoaded reports whether the node's running config actually has
// apps.cache configured. Useful to disambiguate "cache module missing in
// Caddy build" from "config was pushed without apps.cache" - both surface
// as 404 from PurgeCache but require different operator action.
func (c *Client) CacheAppLoaded(ctx context.Context) (bool, error) {
	b, err := c.GetRaw(ctx, "/config/apps/cache")
	if err != nil {
		if strings.Contains(err.Error(), "404") {
			return false, nil
		}
		return false, err
	}
	return len(b) > 0 && string(b) != "null\n" && string(b) != "null", nil
}

// maxAdminResponse caps the body we read back from a Caddy admin API. A
// compromised or malfunctioning node could otherwise force the panel to
// allocate arbitrary memory on every health probe or drift check
// (security review P1).
const maxAdminResponse = 32 << 20 // 32 MiB

// ErrPathAbsent marks the answer Caddy gives for a config path it does not
// have, as opposed to a node or proxy that failed to answer.
var ErrPathAbsent = errors.New("caddy GET")

// GetRaw fetches the JSON value at a config path.
func (c *Client) GetRaw(ctx context.Context, path string) ([]byte, error) {
	if c.blocked != nil {
		return nil, c.blocked
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, err
	}
	c.authorize(req)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w %s: %s", ErrPathAbsent, path, resp.Status)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("caddy GET %s: %s", path, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxAdminResponse))
}

// configTimeout covers config writes. Caddy provisions the whole config again
// before it answers one, which takes several seconds on a busy node with
// thousands of hosts; giving up earlier reports an applied config as failed.
// The caller's context still ends the request sooner.
const configTimeout = 30 * time.Second

func (c *Client) do(ctx context.Context, method, path string, body io.Reader, ct string) error {
	if c.blocked != nil {
		return c.blocked
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	c.authorize(req)
	hc := *c.hc
	hc.Timeout = max(hc.Timeout, configTimeout)
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("caddy %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		// Bound the error body too - a misbehaving node could otherwise
		// stream gigabytes of error text into every push error log.
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if method == http.MethodPost && path == "/load" && resp.StatusCode == http.StatusBadRequest &&
			!bytes.Contains(msg, []byte("loading storage module")) {
			return fmt.Errorf("%w%s: %s", ErrConfigRejected, strings.TrimPrefix(resp.Status, "400"), msg)
		}
		return fmt.Errorf("caddy %s %s: %s: %s", method, path, resp.Status, string(msg))
	}
	return nil
}

// authorize attaches the node-agent bearer token when this client has one.
func (c *Client) authorize(req *http.Request) {
	if c.auth != "" {
		req.Header.Set("Authorization", "Bearer "+c.auth)
	}
}

// ErrNotFound is returned by higher-level helpers when a config node is absent.
var ErrNotFound = errors.New("caddy: config node not found")
