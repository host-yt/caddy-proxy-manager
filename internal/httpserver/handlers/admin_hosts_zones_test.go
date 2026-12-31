package handlers

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestHostZone(t *testing.T) {
	for in, want := range map[string]string{
		"app.example.com":     "example.com",
		"example.com":         "example.com",
		"example.com.pl":      "example.com.pl",
		"www.example.com.pl":  "example.com.pl",
		"*.example.com":       "example.com",
		"a.b.example.co.uk":   "example.co.uk",
		" App.Example.COM. ":  "example.com",
		"10.0.0.1":            "10.0.0.1",
		"2001:db8::1":         "2001:db8::1",
		"localhost":           "localhost",
		"co.uk":               "co.uk",
		"user.github.io":      "user.github.io",
		"blog.user.github.io": "user.github.io",
		"":                    "",
	} {
		if got := hostZone(in); got != want {
			t.Errorf("hostZone(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGroupHostZonesOrder(t *testing.T) {
	zones := groupHostZones([]hostLite{
		{1, "b.example.com", "", "active"},
		{2, "a.example.com", "/z", "failed"},
		{3, "a.example.com", "", "pending_ssl"},
		{4, "example.com", "", "disabled"},
		{5, "x.alpha.test", "", "active"},
	})
	if len(zones) != 2 || zones[0].Name != "alpha.test" || zones[1].Name != "example.com" {
		t.Fatalf("zones = %+v", zones)
	}
	z := zones[1]
	if z.Total != 4 || z.Active != 1 || z.Failed != 1 || z.Pending != 1 {
		t.Errorf("counts = %+v", z)
	}
	var order []int64
	for _, m := range z.members {
		order = append(order, m.ID)
	}
	if fmt.Sprint(order) != "[4 3 2 1]" {
		t.Errorf("order = %v, want apex first, then domain and path", order)
	}
}

func seedHosts(t *testing.T, db *sql.DB, serviceID int, domains ...string) {
	t.Helper()
	for i, d := range domains {
		if _, err := db.Exec(`INSERT INTO routes (service_id, caddy_node_id, domain, upstream_port, status, updated_at)
			VALUES (?, 1, ?, 10001, 'active', ?)`, serviceID, d, fmt.Sprintf("2026-01-01 %02d:%02d:00", i/60, i%60)); err != nil {
			t.Fatalf("seed %s: %v", d, err)
		}
	}
}

func hostsPage(t *testing.T, h *AdminHandlers, sess auth.Session, query string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/admin/hosts"+query, nil)
	rec := httptest.NewRecorder()
	h.HostsList(rec, req.WithContext(middleware.ContextWithSession(req.Context(), &sess)))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || strings.Contains(body, "Could not load the hosts list") || !strings.Contains(body, `id="hosts-bulk-form"`) {
		t.Fatalf("hosts list %q failed: status %d", query, rec.Code)
	}
	// Live filtering falls back to a full page load when a region is missing.
	for _, id := range []string{"hosts-total", "hosts-summary", "hosts-list"} {
		if !strings.Contains(body, `id="`+id+`"`) {
			t.Errorf("%q: region %s not rendered", query, id)
		}
	}
	return body
}

var (
	superSess  = auth.Session{UserID: 1, Role: "super_admin"}
	zoneBodyRe = regexp.MustCompile(`<tbody data-zone="([^"]+)">`)
	hostRowRe  = regexp.MustCompile(`<tr id="host-row-\d+"`)
)

func hostRowCount(body string) int { return len(hostRowRe.FindAllString(body, -1)) }

func TestHostsList_ZonesAreNotSplitAcrossPages(t *testing.T) {
	db := mtlsTLSEditDB(t) // adds locked.example, the 31st zone
	var domains []string
	for sub := range 4 {
		for z := range 30 {
			domains = append(domains, fmt.Sprintf("h%d.zone%02d.com", sub, z))
		}
	}
	seedHosts(t, db, 1, domains...)
	h := editFormHandlers(t, db)

	seen := map[string]bool{}
	for page, want := range map[int]int{1: 20, 2: 11} {
		body := hostsPage(t, h, superSess, fmt.Sprintf("?page=%d", page))
		zones := zoneBodyRe.FindAllStringSubmatch(body, -1)
		if len(zones) != want {
			t.Errorf("page %d has %d zones, want %d", page, len(zones), want)
		}
		for _, z := range zones {
			if seen[z[1]] {
				t.Errorf("zone %s is on two pages", z[1])
			}
			seen[z[1]] = true
		}
		if !strings.Contains(body, "(121)") {
			t.Errorf("page %d: total host count missing", page)
		}
	}
	if body := hostsPage(t, h, superSess, "?page=1"); strings.Count(body, "Hosts 4</span>") != 19 { // + locked.example
		t.Errorf("per-domain totals wrong: %d", strings.Count(body, "Hosts 4</span>"))
	}

	// Filters must survive in rendered links; html/template escapes a plain string here.
	body := hostsPage(t, h, superSess, "?q=zone")
	if !strings.Contains(body, `href="/admin/hosts?page=2&amp;q=zone"`) {
		t.Error("next page link lost the filter")
	}
	if !strings.Contains(body, " data-zones-open") {
		t.Error("filtered list must be forced open")
	}
	if strings.Contains(hostsPage(t, h, superSess, ""), " data-zones-open>") {
		t.Error("unfiltered list must honour collapsed domains")
	}
}

func TestHostsList_BigZoneIsBounded(t *testing.T) {
	db := mtlsTLSEditDB(t)
	var domains []string
	for i := range 300 {
		domains = append(domains, fmt.Sprintf("h%03d.big.com", i))
	}
	seedHosts(t, db, 1, domains...)
	h := editFormHandlers(t, db)

	body := hostsPage(t, h, superSess, "")
	if n := hostRowCount(body); n != hostZonePreview+1 { // + locked.example
		t.Errorf("main list shows %d rows, want %d", n, hostZonePreview+1)
	}
	if !strings.Contains(body, `href="/admin/hosts?page=1&amp;zone=big.com"`) || !strings.Contains(body, "Show all hosts (300)") {
		t.Error("link to the whole domain missing")
	}

	body = hostsPage(t, h, superSess, "?zone=BIG.com&page=6&q=h")
	if n := hostRowCount(body); n != 50 || !strings.Contains(body, "h299.big.com") || strings.Contains(body, "locked.example") {
		t.Errorf("last zone page: %d rows", n)
	}
	for _, want := range []string{
		`href="/admin/hosts?page=5&amp;q=h&amp;zone=big.com"`, // previous page
		`href="/admin/hosts?page=1&amp;q=h"`,                  // back to all domains
		`name="zone" value="big.com"`,
		`href="/admin/hosts/new?zone=big.com"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("zone view misses %s", want)
		}
	}
}

func TestHostsList_FlatViewKeepsOrderAndPaging(t *testing.T) {
	db := mtlsTLSEditDB(t)
	var domains []string
	for i := range 60 {
		domains = append(domains, fmt.Sprintf("h%02d.flat.com", i))
	}
	seedHosts(t, db, 1, domains...)
	h := editFormHandlers(t, db)

	body := hostsPage(t, h, superSess, "?view=flat&q=flat.com")
	if hostRowCount(body) != 50 || zoneBodyRe.MatchString(body) {
		t.Errorf("flat page shows %d rows", hostRowCount(body))
	}
	if newest, older := strings.Index(body, "h59.flat.com"), strings.Index(body, "h58.flat.com"); newest < 0 || newest > older {
		t.Error("flat view must list the newest change first")
	}
	for _, want := range []string{
		`href="/admin/hosts?page=2&amp;q=flat.com&amp;view=flat"`,
		`name="view" value="flat"`,
		`href="/admin/hosts?status=active&amp;view=flat"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("flat view misses %s", want)
		}
	}
}

// Two clients share one registrable domain: a scoped admin must see neither the
// other client's hosts nor any trace of them in the counts.
func TestHostsList_ZonesRespectClientScope(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, stmt := range []string{
		`INSERT INTO users (id, email, password_hash, role, is_restricted) VALUES
		   (2, 'restricted@example.test', 'x', 'admin', 1), (5, 'foreign@example.test', 'x', 'client', 0)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (2, 1)`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 5, 'Foreign')`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		   VALUES (2, 2, 'foreign', '10.9.9.10', 10000, 20000, 1, 1)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("seed %q: %v", stmt, err)
		}
	}
	seedHosts(t, db, 1, "own.shared.com")
	seedHosts(t, db, 2, "foreign.shared.com", "foreign.secret.com")
	h := editFormHandlers(t, db)
	h.AdminScope = adminscope.New(h.DB)
	scoped := auth.Session{UserID: 2, Role: "admin", Restricted: true}

	for _, q := range []string{"", "?zone=shared.com", "?view=flat"} {
		body := hostsPage(t, h, scoped, q)
		if !strings.Contains(body, "own.shared.com") {
			t.Errorf("%q: own host missing", q)
		}
		if strings.Contains(body, "foreign.") || strings.Contains(body, "secret.com") {
			t.Errorf("%q: leaks another client's host or domain", q)
		}
		if q != "?view=flat" && (!strings.Contains(body, "Hosts 1</span>") || strings.Contains(body, "Hosts 2</span>")) {
			t.Errorf("%q: domain count includes another client's host", q)
		}
	}
	for _, zone := range []string{"secret.com", "unknown.com", "%3Cscript%3E"} {
		body := hostsPage(t, h, scoped, "?zone="+zone)
		if hostRowCount(body) != 0 || !strings.Contains(body, "No hosts found") || strings.Contains(body, "Hosts 1</span>") {
			t.Errorf("zone %s must look like an unknown one", zone)
		}
	}
	if body := hostsPage(t, h, superSess, "?zone=shared.com"); !strings.Contains(body, "Hosts 2</span>") {
		t.Error("platform admin must see both hosts")
	}
}

func TestHostsNew_ZonePrefill(t *testing.T) {
	h := editFormHandlers(t, mtlsTLSEditDB(t))
	for zone, want := range map[string]string{
		"Example.com":                    ".example.com",
		"":                               "",
		"localhost":                      "",
		"10.0.0.1":                       "",
		"a%22%3E.com":                    "",
		strings.Repeat("a.", 130) + "io": "",
	} {
		req := httptest.NewRequest(http.MethodGet, "/admin/hosts/new?zone="+zone, nil)
		rec := httptest.NewRecorder()
		h.HostsNew(rec, req.WithContext(middleware.ContextWithSession(req.Context(), &superSess)))
		if !strings.Contains(rec.Body.String(), `name="domain" value="`+want+`"`) {
			t.Errorf("zone %q: domain field is not prefilled with %q", zone, want)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/admin/hosts?zone=example.com", nil)
	rec := httptest.NewRecorder()
	h.renderHostsNewErr(rec, req.WithContext(middleware.ContextWithSession(req.Context(), &superSess)), hostsNewForm{Domain: "typed.other.com"}, "bad port")
	if !strings.Contains(rec.Body.String(), `name="domain" value="typed.other.com"`) {
		t.Error("the user's own value must survive a validation error")
	}
}

func TestHostsList_GroupingIsCapped(t *testing.T) {
	prev := hostZoneScanCap
	hostZoneScanCap = 3
	t.Cleanup(func() { hostZoneScanCap = prev })

	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)
	// old.test is the least recently changed, so it falls past the cap.
	seedHosts(t, db, 1, "old.test", "app.old.test", "a.new.test", "b.new.test", "c.new.test", "xold.test")

	body := hostsPage(t, h, superSess, "")
	if !strings.Contains(body, "Too many hosts to group") || strings.Contains(body, `data-zone="old.test"`) {
		t.Error("capped list must say so and skip the oldest zone")
	}
	body = hostsPage(t, h, superSess, "?zone=old.test")
	if strings.Contains(body, "Too many hosts to group") || hostRowCount(body) != 2 {
		t.Errorf("zone page must find its own hosts past the cap, rows = %d", hostRowCount(body))
	}
}

// Live filtering swaps only #hosts-list, so a load error has to be inside it.
func TestHostsList_LoadErrorIsInsideTheLiveRegion(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)
	if _, err := db.Exec(`DROP TABLE log_rollups`); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"", "?view=flat"} {
		req := httptest.NewRequest(http.MethodGet, "/admin/hosts"+query, nil)
		rec := httptest.NewRecorder()
		h.HostsList(rec, req.WithContext(middleware.ContextWithSession(req.Context(), &superSess)))
		_, list, ok := strings.Cut(rec.Body.String(), `<div id="hosts-list">`)
		list, _, _ = strings.Cut(list, "</table>")
		if !ok || !strings.Contains(list, "Could not load the hosts list") || strings.Contains(list, "No hosts found") {
			t.Errorf("%q: error missing from the list or shown as empty", query)
		}
	}
}

// Lookalike domains must not use up the cap of a domain page.
func TestHostsList_ZonePageIgnoresLookalikes(t *testing.T) {
	prev := hostZoneScanCap
	hostZoneScanCap = 3
	t.Cleanup(func() { hostZoneScanCap = prev })

	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)
	seedHosts(t, db, 1, "acme.co", "a.acme.com", "b.acme.com", "c.acme.com", "d.acme.com")

	body := hostsPage(t, h, superSess, "?zone=acme.co")
	if strings.Contains(body, "Too many hosts to group") || hostRowCount(body) != 1 {
		t.Errorf("zone page rows = %d, want 1 and no cap notice", hostRowCount(body))
	}
}
