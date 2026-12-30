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
