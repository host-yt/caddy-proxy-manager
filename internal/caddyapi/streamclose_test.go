package caddyapi

import (
	"encoding/json"
	"strings"
	"testing"
)

// Every reverse_proxy handler must carry a stream_close_delay so a config load
// never closes upgraded streams synchronously under Caddy's config lock (#181).
func TestReverseProxyHandlersGetStreamCloseDelay(t *testing.T) {
	plain := Route{ID: "1", Hosts: []string{"app.example.com"}, UpstreamIP: "10.0.0.5", UpstreamPort: 30000}
	console := Route{ID: "2", Hosts: []string{"kvm.example.com"}, UpstreamIP: "10.0.0.6", UpstreamPort: 30001, External: true, WebSocket: true}

	check := func(name string, v any, wantDelays ...string) {
		t.Helper()
		var proxies []map[string]any
		var walk func(any)
		walk = func(x any) {
			switch m := x.(type) {
			case map[string]any:
				if m["handler"] == "reverse_proxy" {
					proxies = append(proxies, m)
				}
				for _, c := range m {
					walk(c)
				}
			case []any:
				for _, c := range m {
					walk(c)
				}
			}
		}
		b, _ := json.Marshal(v)
		var decoded any
		_ = json.Unmarshal(b, &decoded)
		walk(decoded)
		if len(proxies) == 0 {
			t.Fatalf("%s: no reverse_proxy handler in %s", name, b)
		}
		for _, p := range proxies {
			d, _ := p["stream_close_delay"].(string)
			ok := false
			for _, w := range wantDelays {
				ok = ok || d == w
			}
			if !ok {
				t.Errorf("%s: reverse_proxy stream_close_delay=%q, want one of %v", name, d, wantDelays)
			}
		}
	}

	check("BuildRoute plain", BuildRoute(plain), defaultStreamCloseDelay)
	check("BuildRoute console", BuildRoute(console), "15m")
	cfg := BuildNodeConfig([]Route{plain, console}, NodeSettings{})
	check("BuildNodeConfig", cfg, defaultStreamCloseDelay, "15m")
	if b, _ := json.Marshal(cfg); !strings.Contains(string(b), `"stream_close_delay":"15m"`) {
		t.Error("BuildNodeConfig: external console lost its own 15m delay")
	}
}
