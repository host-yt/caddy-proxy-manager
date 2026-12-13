package accesslog

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

type routeEntry struct {
	id           int64 // zero reserves an infrastructure match
	hosts, paths []string
}

// NodeRouteIndex is the ordered HTTP matcher set generated for an authenticated
// node. Keep infrastructure entries in order so they cannot fall through to a
// tenant matcher.
type NodeRouteIndex []routeEntry

type RouteIndexLoader func(context.Context, int64) (NodeRouteIndex, error)

// NewNodeRouteIndex projects the top-level Caddy routes produced by
// BuildNodeConfig. Only the host/path matchers and identity are retained.
func NewNodeRouteIndex(config map[string]any) (NodeRouteIndex, error) {
	apps, _ := config["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	server, _ := servers["srv0"].(map[string]any)
	rs, ok := server["routes"].([]any)
	if !ok {
		return nil, fmt.Errorf("missing Caddy HTTP route list")
	}
	idx := make(NodeRouteIndex, 0, len(rs))
	for _, raw := range rs {
		route, _ := raw.(map[string]any)
		name, _ := route["@id"].(string)
		var id int64
		switch {
		case name == "route_panel_self", strings.HasPrefix(name, "hpg_wstunnel_"):
		default:
			var err error
			id, err = strconv.ParseInt(strings.TrimPrefix(name, "route_"), 10, 64)
			if !strings.HasPrefix(name, "route_") || err != nil || id <= 0 {
				return nil, fmt.Errorf("unrecognized Caddy HTTP route ID %q", name)
			}
		}
		sets, _ := route["match"].([]any)
		if len(sets) != 1 {
			return nil, fmt.Errorf("unexpected match sets on Caddy route %q", name)
		}
		match, _ := sets[0].(map[string]any)
		hosts, _ := match["host"].([]string)
		paths, _ := match["path"].([]string)
		if len(hosts) == 0 || (len(match) != 1 && !(len(match) == 2 && len(paths) > 0)) {
			return nil, fmt.Errorf("unexpected matcher on Caddy route %q", name)
		}
		ent := routeEntry{id: id, paths: paths}
		for _, host := range hosts {
			ascii, err := idna.ToASCII(host)
			if err != nil || ascii == "" || strings.Contains(ascii, "{") {
				return nil, fmt.Errorf("unsupported host matcher on Caddy route %q", name)
			}
			ent.hosts = append(ent.hosts, ascii)
		}
		idx = append(idx, ent)
	}
	return idx, nil
}

// Resolve follows Caddy's first matching route. An unsupported path matcher
// stops attribution for its host: a later route may be shadowed by it.
func (idx NodeRouteIndex) Resolve(host, uri string) (int64, bool) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	if host == "" {
		return 0, false
	}
	u, err := url.ParseRequestURI(uri)
	if err != nil || !strings.HasPrefix(u.Path, "/") {
		return 0, false
	}
	requestPath := strings.ToLower(u.Path)
	cleaned := path.Clean(requestPath)
	if cleaned != "/" && strings.HasSuffix(requestPath, "/") {
		cleaned += "/"
	}
	for _, ent := range idx {
		if !matchesHost(ent.hosts, host) {
			continue
		}
		if len(ent.paths) == 0 {
			return ent.id, ent.id > 0
		}
		for _, p := range ent.paths {
			if strings.ContainsAny(p, "%{") || strings.Contains(p, "//") {
				return 0, false
			}
			if matchesPath(strings.ToLower(p), cleaned) {
				return ent.id, ent.id > 0
			}
		}
	}
	return 0, false
}

func matchesHost(patterns []string, host string) bool {
	for _, p := range patterns {
		if strings.EqualFold(p, host) {
			return true
		}
		if !strings.Contains(p, "*") {
			continue
		}
		want, got := strings.Split(p, "."), strings.Split(host, ".")
		if len(want) != len(got) {
			continue
		}
		matches := true
		for i, label := range want {
			if label != "*" && !strings.EqualFold(label, got[i]) {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

// Caddy's fast wildcard cases differ from path.Match: /api* can span slashes.
func matchesPath(pattern, requestPath string) bool {
	switch strings.Count(pattern, "*") {
	case 1:
		if pattern == "*" {
			return true
		}
		if p, ok := strings.CutPrefix(pattern, "*"); ok {
			return strings.HasSuffix(requestPath, p)
		}
		if p, ok := strings.CutSuffix(pattern, "*"); ok {
			return strings.HasPrefix(requestPath, p)
		}
	case 2:
		if strings.HasPrefix(pattern, "*") && strings.HasSuffix(pattern, "*") {
			return strings.Contains(requestPath, pattern[1:len(pattern)-1])
		}
	}
	ok, _ := path.Match(pattern, requestPath)
	return ok
}
