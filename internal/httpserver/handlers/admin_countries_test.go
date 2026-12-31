package handlers

import (
	"bytes"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/accesslog"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func TestCountryOptions(t *testing.T) {
	opts := countryOptions("")
	if len(opts) != len(iso2Names) {
		t.Fatalf("got %d options, want %d", len(opts), len(iso2Names))
	}
	if !sort.SliceIsSorted(opts, func(i, j int) bool { return opts[i].Name < opts[j].Name }) {
		t.Error("options are not sorted by name")
	}
	for _, o := range opts {
		if _, err := os.Stat("../../../web/static/img/flags/" + o.Code + ".svg"); err != nil {
			t.Errorf("no flag for %s: %v", o.Code, err)
		}
	}
	if got := len(countryOptions("PL")); got != len(opts) {
		t.Errorf("known code duplicated: %d options", got)
	}
	if got := len(countryOptions("ZZ")); got != len(opts)+1 {
		t.Errorf("unknown current code not listed: %d options", got)
	}
}

func TestHostLogsRenderCountries(t *testing.T) {
	tpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatalf("load admin templates: %v", err)
	}
	d := hostLogsData{
		baseAdminData: baseAdminData{Role: "admin", CSPNonce: "n", Lang: "pl"},
		RouteID:       7,
		Filter:        accesslog.Filter{Country: "ZZ"},
		Entries:       []accesslog.Entry{{Method: "GET", Country: "PL"}, {Method: "GET"}},
	}
	var buf bytes.Buffer
	if err := tpls.Render(&buf, "host_logs", d); err != nil {
		t.Fatalf("render host_logs: %v", err)
	}
	html := buf.String()
	for _, want := range []string{
		`<option value="ZZ" selected>ZZ</option>`,
		`<option value="DE" >Germany</option>`,
		`Dowolny kraj`,
		`/static/img/flags/PL.svg" alt="" loading="lazy" width="18" height="12"> PL</td>`,
		`whitespace-nowrap">-</td>`,
		`data-live="#log-results"`,
		`id="log-results"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("rendered host_logs missing %q", want)
		}
	}
}
