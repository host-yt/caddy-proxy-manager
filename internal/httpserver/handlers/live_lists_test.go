package handlers

import (
	"regexp"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/view"
	"github.com/host-yt/caddy-proxy-manager/internal/wafevents"
)

// A live region missing from a page (say, only from its empty state) silently
// turns "filter while typing" into full page loads.
func TestLiveListRegionsAlwaysRendered(t *testing.T) {
	at, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	client := &adminMapClient{ID: 1, Name: "Acme", Services: []*adminMapService{{ID: 2, Name: "web",
		Routes: []*adminMapRoute{{ID: 3, Domain: "example.com"}}}}}
	pages := []struct {
		name          string
		empty, filled any
	}{
		{"clients", clientsData{Q: "x"}, clientsData{Clients: []clientRow{{ID: 1, DisplayName: "Acme"}}, Total: 1, Sort: "email"}},
		{"services", servicesData{Q: "x"}, servicesData{Services: []serviceRow{{ID: 1, Name: "web"}}}},
		{"users", usersData{Q: "x"}, usersData{Users: []userRow{{ID: 1, Email: "a@example.com", Role: "admin"}}, CanManageScopes: true}},
		{"api_keys", apiKeysData{Q: "x"}, apiKeysData{Keys: []apiKeyRow{{ID: 1, Name: "k"}}, Total: 1}},
		{"audit", auditData{Q: "x"}, auditData{Entries: []auditRow{{Action: "a"}}, Total: 1}},
		{"waf_events", wafEventsData{Filter: wafevents.Filter{RouteID: 7}, CanClear: true},
			wafEventsData{Entries: []wafevents.Event{{ID: 1, RuleID: "1"}}, Total: 1, Suppressions: []wafevents.Suppression{{ID: 1}}}},
		{"map", adminMapData{Query: "x"}, adminMapData{Clients: []*adminMapClient{client}, TotalPages: 1}},
	}
	live := regexp.MustCompile(`data-live="([^"]+)"`)
	for _, p := range pages {
		for state, data := range map[string]any{"empty": p.empty, "filled": p.filled} {
			var sb strings.Builder
			if err := at.Render(&sb, p.name, data); err != nil {
				t.Errorf("%s/%s: %v", p.name, state, err)
				continue
			}
			out := sb.String()
			m := live.FindStringSubmatch(out)
			if m == nil {
				t.Errorf("%s/%s: no live form", p.name, state)
				continue
			}
			for _, sel := range strings.Split(m[1], ",") {
				if n := strings.Count(out, `id="`+strings.TrimPrefix(sel, "#")+`"`); n != 1 {
					t.Errorf("%s/%s: region %s rendered %d times, want 1", p.name, state, sel, n)
				}
			}
			// The clear form must name the filtered route, or it deletes every event.
			if p.name == "waf_events" && state == "empty" {
				i, j := strings.Index(out, `id="waf-clear"`), strings.Index(out, `name="route_id" value="7"`)
				if i < 0 || j < i || j-i > 1500 {
					t.Error("waf_events: clear form in the live region does not carry the route filter")
				}
			}
		}
	}
}
