package handlers

import (
	"bytes"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func renderPortal(t *testing.T, page string, data any) string {
	t.Helper()
	tpls, err := view.LoadAppTemplates()
	if err != nil {
		t.Fatalf("load app templates: %v", err)
	}
	var buf bytes.Buffer
	if err := tpls.Render(&buf, page, data); err != nil {
		t.Fatalf("render %s: %v", page, err)
	}
	return buf.String()
}

func wantHTML(t *testing.T, html string, want, reject []string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(html, s) {
			t.Errorf("missing %q", s)
		}
	}
	for _, s := range reject {
		if strings.Contains(html, s) {
			t.Errorf("unexpected %q", s)
		}
	}
}

func TestClientRoutesEmptyStates(t *testing.T) {
	// The region must exist even without rows, or live search falls back to a full page load.
	region := `id="routes-region"`
	wantHTML(t, renderPortal(t, "routes_list", clientRoutesData{}),
		[]string{region, "No routes mapped"}, []string{"No routes match"})
	wantHTML(t, renderPortal(t, "routes_list", clientRoutesData{Q: "zzz"}),
		[]string{region, "No routes match your search", `value="zzz"`}, []string{"No routes mapped"})
	wantHTML(t, renderPortal(t, "routes_list", clientRoutesData{Routes: []clientRouteRow{{ID: 1, Domain: "a.example.test"}}}),
		[]string{region, "Routes: 1"}, []string{"No routes mapped", "No routes match"})
}

func TestClientListFilters(t *testing.T) {
	two := []clientServiceRow{{ID: 1, Name: "one"}, {ID: 2, Name: "two"}}
	wantHTML(t, renderPortal(t, "services", clientServicesData{Services: two}),
		[]string{`data-filter-rows="#svc-list"`, `id="svc-list"`, `2/2`}, nil)
	wantHTML(t, renderPortal(t, "services", clientServicesData{}), nil, []string{"data-filter-rows"})

	routes := []clientServiceDetailRouteRow{{RouteID: 1, Domain: "a.test", SSL: true}, {RouteID: 2, Domain: "b.test"}}
	wantHTML(t, renderPortal(t, "service_detail", clientServiceDetailData{Routes: routes}),
		[]string{`data-filter-rows="#sroute-rows"`, `id="sroute-rows"`}, nil)

	keys := []clientAPIKeyRow{{ID: 1, Name: "ci"}, {ID: 2, Name: "old", Revoked: true}}
	wantHTML(t, renderPortal(t, "api_keys", clientAPIKeysData{Keys: keys}),
		[]string{`data-filter-rows="#key-rows"`, `id="key-rows"`}, nil)
}

func TestClientTunnelsCapNote(t *testing.T) {
	note := "200 newest tunnels"
	rows := make([]tunnelRow, 199)
	for i := range rows {
		rows[i].ID = int64(i + 1)
	}
	wantHTML(t, renderPortal(t, "tunnels", clientTunnelsData{Tunnels: rows}),
		[]string{`data-filter-rows="#ctun-rows"`, `id="ctun-row-7"`, `data-filter-with="ctun-row-7"`}, []string{note})
	wantHTML(t, renderPortal(t, "tunnels", clientTunnelsData{Tunnels: append(rows, tunnelRow{ID: 200})}),
		[]string{note}, nil)
}
