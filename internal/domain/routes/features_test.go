package routes

import (
	"slices"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/reseller"
)

func TestPackageFeatureChanges(t *testing.T) {
	full := featureState{
		domain: "site.example", path: "/app", ssl: true, ws: true, wildcard: true,
		external: true, waf: true, geo: "deny", cache: true, weighted: true,
		rate: true, window: "1m", events: 100, mode: "fixed",
	}
	got := full.added(featureState{})
	for _, name := range reseller.KnownFeatures {
		if name != "l4" && !slices.Contains(got, name) {
			t.Errorf("missing host grant %q", name)
		}
	}
	root := featureState{locations: map[string]bool{"/": true}}
	child := featureState{locations: map[string]bool{"/app/*": true}}
	exact := featureState{locations: map[string]bool{"/app": true}}
	if len(child.added(root)) != 0 || len(exact.added(child)) != 0 ||
		!slices.Contains(root.added(child), "path") || !slices.Contains(child.added(exact), "path") {
		t.Fatal("only wider location matches need a new grant")
	}
	full.locations = map[string]bool{"/app/*": true}
	narrow := full
	narrow.locations = map[string]bool{"/app/team/*": true}
	narrow.path = "/app/team"
	narrow.window = "60s"
	narrow.events = 50
	if got := narrow.added(full); len(got) != 0 {
		t.Errorf("narrower route requires %v", got)
	}
	if got := full.added(narrow); !slices.Contains(got, "path") || !slices.Contains(got, "ssl") {
		t.Errorf("expanded path requires %v", got)
	}
	if got := (featureState{locations: map[string]bool{"/app/*": true}}).added(featureState{}); !slices.Equal(got, []string{"path"}) {
		t.Errorf("location requires %v", got)
	}
}

func TestPackageFeatureEdits(t *testing.T) {
	old := featureState{
		domain: "site.example", aliases: "app.example", path: "/app",
		ssl: true, ws: true, wildcard: true, zone: "site.example",
		external: true, origin: "origin.example", port: 443,
		waf: true, rules: "original", geo: "deny", countries: "PL,DE", continents: "NA",
		cache: true, ttl: 60, weighted: true, upstreams: map[string]bool{"a:80": true},
		rate: true, window: "1m", events: 100, key: "static", mode: "fixed", ip: "192.0.2.1",
	}
	for _, tc := range []struct {
		name string
		edit func(*featureState)
		want []string
	}{
		{"drop alias", func(f *featureState) { f.aliases = "" }, nil},
		{"swap primary", func(f *featureState) { f.domain, f.aliases = f.aliases, f.domain }, nil},
		{"change zone", func(f *featureState) { f.zone = "example" }, []string{"wildcard", "dns01"}},
		{"change origin", func(f *featureState) { f.origin = "other.example" }, []string{"external"}},
		{"change origin port", func(f *featureState) { f.port = 8443 }, []string{"external"}},
		{"block", func(f *featureState) { f.block = true }, []string{"waf"}},
		{"change directives", func(f *featureState) { f.rules = "changed" }, []string{"waf"}},
		{"clear directives", func(f *featureState) { f.rules = "" }, nil},
		{"remove country", func(f *featureState) { f.countries = "DE" }, nil},
		{"replace country", func(f *featureState) { f.countries = "DE,NL" }, []string{"geo"}},
		{"add continent", func(f *featureState) { f.continents = "NA,AS" }, []string{"geo"}},
		{"change mode", func(f *featureState) { f.geo = "allow" }, []string{"geo"}},
		{"shorter cache", func(f *featureState) { f.ttl-- }, nil},
		{"remove upstream", func(f *featureState) { f.upstreams = nil }, nil},
		{"change key", func(f *featureState) { f.key = "{http.vars.client_ip}" }, []string{"rate_limit"}},
		{"longer window", func(f *featureState) { f.window = "2m" }, nil},
		{"different address", func(f *featureState) { f.ip = "192.0.2.2" }, []string{"egress"}},
		{"default egress", func(f *featureState) { f.mode = "default" }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := old
			tc.edit(&next)
			if got := next.added(old); !slices.Equal(got, tc.want) {
				t.Fatalf("required grants %v, want %v", got, tc.want)
			}
		})
	}
	// Adding an alias extends every enabled feature to the new hostname.
	next := old
	next.aliases += ",another.example"
	if got, want := next.added(old), next.added(featureState{}); !slices.Equal(got, want) {
		t.Fatalf("new alias requires %v, want %v", got, want)
	}
}

func TestPackagePathContainment(t *testing.T) {
	for _, tc := range []struct {
		name, from, to           string
		external, strip, stripTo bool
		want                     []string
	}{
		{"literal prefix", "/api", "/api-v2", false, false, false, nil},
		{"wider prefix", "/api-v2", "/api", false, false, false, []string{"ssl", "path"}},
		{"unrelated prefix", "/api", "/v2", false, false, false, []string{"ssl", "path"}},
		{"removed prefix", "/api", "", false, false, false, []string{"ssl"}},
		{"new path feature", "", "/api", false, false, false, []string{"path"}},
		{"root matches all", "/", "", true, true, false, nil},
		{"internal ignores strip", "/api", "/api-v2", false, true, true, nil},
		{"external without strip", "/api", "/api-v2", true, false, false, nil},
		{"stripped sibling", "/api", "/api-v2", true, true, true, []string{"ssl", "path", "external"}},
		{"stripped child", "/api", "/api/v2", true, true, false, nil},
		{"stored literal brace", "/api}", "/api%7D/v2", true, true, false, nil},
		{"stored literal brace sibling", "/api}", "/api%7D-v2", true, true, true, []string{"ssl", "path", "external"}},
		{"stripped trailing slash", "/api/", "/api", true, true, true, nil},
		{"strip narrows", "/api", "/api", true, false, true, nil},
		{"strip adds exact path", "/api/", "/api/", true, false, true, []string{"ssl", "path", "external"}},
		{"remove strip widens", "/api", "/api", true, true, false, []string{"ssl", "path", "external"}},
		{"remove strip drops exact path", "/api", "/api/", true, true, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := featureState{path: tc.from, ssl: true, external: tc.external, strip: tc.strip}
			next := old
			next.path, next.strip = tc.to, tc.stripTo
			if got := next.added(old); !slices.Equal(got, tc.want) {
				t.Fatalf("required grants %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPackageFeatureExpansion(t *testing.T) {
	old := featureState{
		domain: "site.example", aliases: "app.example", path: "/app",
		ssl: true, ws: true, wildcard: true, zone: "example",
		external: true, origin: "origin.example", port: 443, waf: true,
		geo: "deny", countries: "PL,US", continents: "EU", cache: true, ttl: 60,
		weighted: true, upstreams: map[string]bool{"a:80": true},
		rate: true, window: "1m", events: 100, mode: "fixed", ip: "192.0.2.1",
	}
	for _, tc := range []struct {
		name string
		edit func(*featureState)
		want []string
	}{
		{"wildcard zone", func(f *featureState) { f.zone = "site.example" }, []string{"wildcard", "dns01"}},
		{"origin", func(f *featureState) { f.origin = "other.example" }, []string{"external"}},
		{"external port", func(f *featureState) { f.port++ }, []string{"external"}},
		{"rules", func(f *featureState) { f.rules = "rule" }, []string{"waf"}},
		{"country added", func(f *featureState) { f.countries = "PL,US,DE" }, []string{"geo"}},
		{"country removed", func(f *featureState) { f.countries = "US" }, nil},
		{"continent", func(f *featureState) { f.continents = "AS" }, []string{"geo"}},
		{"rate key", func(f *featureState) { f.key = "key" }, []string{"rate_limit"}},
		{"egress", func(f *featureState) { f.ip = "192.0.2.2" }, []string{"egress"}},
		{"member", func(f *featureState) { f.upstreams = map[string]bool{"b:80": true} }, []string{"weighted_lb"}},
		{"remove member", func(f *featureState) { f.upstreams = nil }, nil},
		{"alias removed", func(f *featureState) { f.aliases = "" }, nil},
		{"new alias", func(f *featureState) { f.aliases = "new.example" }, old.added(featureState{})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := old
			tc.edit(&next)
			if got := next.added(old); !slices.Equal(got, tc.want) {
				t.Fatalf("required grants %v, want %v", got, tc.want)
			}
		})
	}
}
