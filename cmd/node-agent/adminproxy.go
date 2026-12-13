package main

// Admin proxy: the node-agent fronting this node's Caddy Admin API.
//
// Caddy's admin API has no authentication of its own, so publishing it on the
// node's WireGuard address makes "can route to <wg-ip>:2019" equivalent to root
// on that node - anything on the control-plane mesh can POST /load and replace
// every tenant's routes. That is the topology documented in
// docs/SECURITY.md#caddy-admin-api---known-limitation.
//
// With this listener the panel talks to the agent instead: Caddy binds
// 127.0.0.1 and the only writer to it is this process, which authenticates the
// caller with a per-node key issued by the panel at join time and refuses any
// request outside a small method+path allow-list.
//
// Opt-in and dormant unless both HPG_ADMIN_PROXY_LISTEN and
// HPG_ADMIN_PROXY_KEY are set, so an existing node keeps its current topology
// until the operator migrates it.

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxAdminBody bounds a proxied request body. A full /load for a large fleet is
// a few MB of JSON; 32 MiB is far above that and stops a caller pinning memory
// on the node before the allow-list has even run.
const maxAdminBody = 32 << 20

// adminProxyConfig is the listener's configuration, all from env.
type adminProxyConfig struct {
	Listen   string // HPG_ADMIN_PROXY_LISTEN, e.g. "10.66.0.2:2021"
	Key      string // HPG_ADMIN_PROXY_KEY, issued by the panel at join
	AdminURL string // HPG_CADDY_ADMIN_URL, e.g. "http://127.0.0.1:2019"
	// AdminSocket is Caddy's admin endpoint as a filesystem socket
	// (HPG_CADDY_ADMIN_SOCKET, e.g. "/opt/hostyt-node/admin/caddy-admin.sock",
	// shared with the Caddy container through a bind mount). Optional: when
	// set it is used whenever something is actually listening on it, and
	// AdminURL stays the fallback. The agent follows the listener when an operator moves it.
	AdminSocket string
}

// enabled reports whether the operator configured the proxy.
func (c adminProxyConfig) enabled() bool { return c.Listen != "" && c.Key != "" }

// validate rejects a configuration that would be unsafe rather than starting a
// listener that only looks protected.
func (c adminProxyConfig) validate() error {
	if len(c.Key) < 32 {
		return errors.New("HPG_ADMIN_PROXY_KEY must be at least 32 characters")
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return errors.New("HPG_ADMIN_PROXY_LISTEN must be host:port")
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		// The key is the gate, but binding the whole world is never what the
		// operator meant: this belongs on the WireGuard address.
		return errors.New("HPG_ADMIN_PROXY_LISTEN must name an address (bind the WireGuard IP, not 0.0.0.0)")
	}
	u, err := url.Parse(c.AdminURL)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return errors.New("HPG_CADDY_ADMIN_URL must be an http:// URL")
	}
	if c.AdminSocket != "" && !strings.HasPrefix(c.AdminSocket, "/") {
		return errors.New("HPG_CADDY_ADMIN_SOCKET must be an absolute path")
	}
	return nil
}

// socketLive reports whether something accepts connections on path. Caddy
// leaves the socket file behind when a config push moves the admin endpoint
// back to TCP, so the file existing is not evidence of a listener.
func socketLive(path string) bool {
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// unixHTTPClient dials one filesystem socket for every request. The host in
// the URL is a placeholder: it is never resolved.
func unixHTTPClient(path string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", path)
			},
		},
	}
}

// socketBase is the placeholder origin used for socket-dialed admin requests.
const socketBase = "http://caddy-admin.invalid"

const (
	adminConfigPath = "/config/"
	adminRoutesPath = "/config/apps/http/servers/srv0/routes"
	adminCachePath  = "/config/apps/cache"
)

func adminProxyAllowed(method, path string) bool {
	if strings.Contains(path, "..") {
		return false
	}
	switch method {
	case http.MethodGet:
		return path == "/config" || strings.HasPrefix(path, adminConfigPath)
	case http.MethodPost:
		return path == "/load" || path == adminRoutesPath || strings.HasPrefix(path, "/souin-api/")
	case http.MethodPatch, http.MethodDelete:
		if method == http.MethodPatch && path == adminCachePath {
			return true
		}
		id, ok := strings.CutPrefix(path, "/id/route_")
		n, err := strconv.ParseInt(id, 10, 64)
		return ok && err == nil && n > 0 && strconv.FormatInt(n, 10) == id
	}
	return false
}

// readAdminConfig obtains a Caddy config snapshot and its path-scoped ETag.
// If-Match makes the later write conditional on that snapshot inside Caddy.
func readAdminConfig(ctx context.Context, up *http.Client, base, path string, dst any) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return "", err
	}
	resp, err := up.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	etag := resp.Header.Get("ETag")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(etag, `"`+path+" ") {
		return "", fmt.Errorf("cannot read Caddy config snapshot (status %d)", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAdminBody+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxAdminBody {
		return "", errors.New("config snapshot exceeds the proxy limit")
	}
	return etag, json.Unmarshal(body, dst)
}

// adminUpstreamRequest translates panel operations that need node-local context.
// /load cannot take If-Match, so use Caddy's equivalent conditional root PATCH.
// ID mutations are sent to a concrete route index, never to Caddy's global
// alias table, which can refer to objects outside the managed route array.
func adminUpstreamRequest(w http.ResponseWriter, r *http.Request, ctx context.Context, up *http.Client, base string) (*http.Request, bool) {
	path, method := r.URL.Path, r.Method
	body, ct := io.Reader(r.Body), r.Header.Get("Content-Type")
	var etag string
	switch {
	case path == "/config":
		// Caddy redirects this spelling to /config/. Keep supporting it
		// without following upstream redirects.
		path = adminConfigPath
	case path == "/load":
		if mediaType, _, err := mime.ParseMediaType(ct); ct != "" && (err != nil || mediaType != "application/json") {
			http.Error(w, "expected a JSON configuration", http.StatusUnsupportedMediaType)
			return nil, false
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = http.NewResponseController(w).SetReadDeadline(deadline)
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			status := http.StatusBadRequest
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				status = http.StatusRequestEntityTooLarge
			}
			http.Error(w, "could not read configuration", status)
			return nil, false
		}
		var next map[string]json.RawMessage
		if err := json.Unmarshal(data, &next); err != nil || next == nil {
			http.Error(w, "expected a JSON configuration object", http.StatusBadRequest)
			return nil, false
		}
		var current map[string]json.RawMessage
		etag, err = readAdminConfig(ctx, up, base, adminConfigPath, &current)
		if err != nil {
			http.Error(w, "could not read Caddy admin settings", http.StatusBadGateway)
			return nil, false
		}
		// Caddy unmarshals its Config struct with case-insensitive field
		// matching. Strip all spellings from the caller before restoring the
		// live settings, including when the live config omits admin entirely.
		for key := range next {
			if strings.EqualFold(key, "admin") {
				delete(next, key)
			}
		}
		for key, value := range current {
			if strings.EqualFold(key, "admin") {
				next[key] = value
			}
		}
		data, err = json.Marshal(next)
		if err != nil {
			http.Error(w, "could not encode configuration", http.StatusInternalServerError)
			return nil, false
		}
		path, method, body, ct = adminConfigPath, http.MethodPatch, bytes.NewReader(data), "application/json"

	case strings.HasPrefix(path, "/id/"):
		var routes []map[string]json.RawMessage
		var err error
		etag, err = readAdminConfig(ctx, up, base, adminRoutesPath, &routes)
		if err != nil {
			http.Error(w, "could not read Caddy routes", http.StatusBadGateway)
			return nil, false
		}
		id := strings.TrimPrefix(path, "/id/")
		index := -1
		for i, route := range routes {
			var tag string
			if json.Unmarshal(route["@id"], &tag) != nil || tag != id {
				continue
			}
			if index >= 0 {
				http.Error(w, "ambiguous route ID", http.StatusConflict)
				return nil, false
			}
			index = i
		}
		if index < 0 {
			http.Error(w, "route ID not found", http.StatusNotFound)
			return nil, false
		}
		path = adminRoutesPath + "/" + strconv.Itoa(index)
	}

	// Encode the validated path as a path, never as query or fragment syntax.
	target := base + (&url.URL{Path: path, RawQuery: r.URL.RawQuery}).String()
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return nil, false
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if etag != "" {
		req.Header.Set("If-Match", etag)
	}
	return req, true
}

// adminProxyHandler authenticates the caller and forwards the request to the
// node-local Caddy admin API.
func adminProxyHandler(cfg adminProxyConfig, log *slog.Logger) http.Handler {
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: noRedirect}
	sockClient := unixHTTPClient(cfg.AdminSocket, 30*time.Second)
	sockClient.CheckRedirect = noRedirect
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		// Constant-time: the key is a bearer secret, so a comparison whose
		// timing depends on the prefix leaks it byte by byte.
		if subtle.ConstantTimeCompare([]byte(token), []byte(cfg.Key)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !adminProxyAllowed(r.Method, r.URL.Path) {
			log.Warn("admin proxy refused a request outside the allow-list",
				"method", r.Method, "path", r.URL.Path, "remote", r.RemoteAddr)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxAdminBody)
		// Follow node-local listener changes: prefer a live socket, otherwise use TCP.
		base, up := strings.TrimSuffix(cfg.AdminURL, "/"), client
		if cfg.AdminSocket != "" && socketLive(cfg.AdminSocket) {
			base, up = socketBase, sockClient
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		req, ok := adminUpstreamRequest(w, r, ctx, up, base)
		if !ok {
			return
		}
		resp, err := up.Do(req)
		if err != nil {
			log.Warn("admin proxy upstream failed", "method", r.Method, "path", r.URL.Path, "err", err)
			http.Error(w, "caddy unreachable", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, maxAdminBody))
	})
}

// startAdminProxy runs the listener until ctx is done. A no-op when the proxy
// is not configured; a configuration error is fatal, because a half-configured
// proxy would leave the operator believing the admin API is authenticated.
func startAdminProxy(ctx context.Context, log *slog.Logger, cfg adminProxyConfig) (*http.Server, error) {
	if !cfg.enabled() {
		if cfg.Listen != "" || cfg.Key != "" {
			return nil, errors.New("admin proxy needs both HPG_ADMIN_PROXY_LISTEN and HPG_ADMIN_PROXY_KEY")
		}
		return nil, nil
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           adminProxyHandler(cfg, log),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	log.Info("admin proxy listening; Caddy admin API should now bind 127.0.0.1 or a socket only",
		"listen", cfg.Listen, "upstream", cfg.AdminURL, "upstream_socket", cfg.AdminSocket)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("admin proxy stopped", "err", err)
		}
	}()
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	return srv, nil
}
