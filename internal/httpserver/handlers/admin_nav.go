package handlers

import "slices"

// NavItem is one page inside an area of the admin panel.
type NavItem struct {
	Key    string // page key passed to render()
	Label  string // i18n key
	URL    string
	Active bool

	show     bool
	confined bool // reachable by reseller-admins and restricted admins
}

// NavArea is one sidebar entry. Its pages are listed as tabs on the page.
type NavArea struct {
	Key    string
	Label  string // i18n key
	Icon   string // name for the "icon" template func
	URL    string
	Active bool
	Count  int // things waiting for the admin; 0 shows nothing
	Items  []NavItem
}

// navPageAlias maps detail pages to the list page they belong to.
var navPageAlias = map[string]string{
	"hosts_new": "hosts", "hosts_edit": "hosts", "host_logs": "hosts",
	"streams_edit": "streams", "manual_certs": "certs",
	"client_detail": "clients", "tunnel_detail": "tunnels",
	"node_detail": "nodes", "node_edit": "nodes", "mtls_crl": "mtls",
	"api_keys": "settings",
}

// Nav returns the areas this admin may open, with the current one marked.
// The sidebar, the area tabs, the phone tab bar and the command palette all
// read it, so a page can not be reachable from one and missing in another.
func (d baseAdminData) Nav(page string) []NavArea {
	f, super := d.Features, d.Role == "super_admin"
	if d.Role == "support" {
		return navAreas(page, false, []NavArea{
			{Key: "tunnels", Label: "nav.tunnels", Icon: "tunnel", Items: []NavItem{{Key: "tunnels", Label: "nav.tunnels", URL: "/admin/tunnels", show: true}}},
			{Key: "map", Label: "nav.map", Icon: "map", Items: []NavItem{{Key: "map", Label: "nav.map", URL: "/admin/map", show: true}}},
			{Key: "worldmap", Label: "nav.worldmap", Icon: "globe", Items: []NavItem{{Key: "worldmap", Label: "nav.worldmap", URL: "/admin/worldmap", show: true}}},
		})
	}
	customers := f.Clients || f.Plans || f.Services
	security := f.Users || f.WAF || f.Certs || f.Audit || f.ExternalAllowlist
	platform := f.Backups || f.Settings || f.DNSProviders || f.NPMImport || super
	return navAreas(page, d.Confined, []NavArea{
		{Key: "dashboard", Label: "nav.dashboard", Icon: "grid", Items: []NavItem{
			{Key: "dashboard", Label: "nav.dashboard", URL: "/admin", show: true, confined: true},
		}},
		{Key: "hosts", Label: "nav.hosts", Icon: "globe", Count: d.FailedHosts, Items: []NavItem{
			{Key: "hosts", Label: "nav.hosts", URL: "/admin/hosts", show: f.Hosts, confined: true},
			{Key: "streams", Label: "nav.streams", URL: "/admin/streams", show: f.Streams, confined: true},
			{Key: "certs", Label: "nav.certs", URL: "/admin/certs", show: f.Certs},
		}},
		{Key: "clients", Label: "nav.clients", Icon: "users", Items: []NavItem{
			{Key: "clients", Label: "nav.clients", URL: "/admin/clients", show: f.Clients, confined: true},
			{Key: "services", Label: "nav.services", URL: "/admin/services", show: f.Services, confined: true},
			{Key: "plans", Label: "nav.plans", URL: "/admin/plans", show: f.Plans, confined: true},
			{Key: "servers", Label: "nav.servers", URL: "/admin/servers", show: f.Services, confined: true},
			{Key: "resellers", Label: "nav.resellers", URL: "/admin/resellers", show: customers && super},
		}},
		{Key: "tunnels", Label: "nav.tunnels", Icon: "tunnel", Items: []NavItem{
			{Key: "tunnels", Label: "nav.tunnels", URL: "/admin/tunnels", show: f.Tunnels, confined: true},
		}},
		{Key: "nodes", Label: "nav.nodes_short", Icon: "server", Count: d.PendingNodes, Items: []NavItem{
			{Key: "nodes", Label: "nav.nodes", URL: "/admin/nodes", show: f.Nodes},
			{Key: "node_groups", Label: "nav.node_groups", URL: "/admin/node-groups", show: f.Nodes},
		}},
		{Key: "security", Label: "nav.security", Icon: "shield", Items: []NavItem{
			// The fleet-wide WAF and mTLS pages answer 403 to everybody else.
			{Key: "waf_events", Label: "nav.waf", URL: "/admin/waf", show: f.WAF && super},
			{Key: "access_groups", Label: "nav.access_groups", URL: "/admin/access-groups", show: security},
			{Key: "mtls", Label: "nav.mtls", URL: "/admin/mtls", show: f.Certs && super},
			{Key: "external_allowlist", Label: "nav.external_allowlist", URL: "/admin/settings/external-allowlist", show: f.ExternalAllowlist},
			{Key: "users", Label: "nav.users", URL: "/admin/users", show: f.Users},
			{Key: "audit", Label: "nav.audit", URL: "/admin/audit", show: f.Audit},
			{Key: "legacy_aliases", Label: "nav.legacy_aliases", URL: "/admin/legacy-aliases", show: security && super},
		}},
		{Key: "insights", Label: "nav.insights", Icon: "chart", Items: []NavItem{
			{Key: "stats", Label: "nav.stats", URL: "/admin/stats", show: f.Stats},
			{Key: "map", Label: "nav.map", URL: "/admin/map", show: f.Map, confined: true},
			{Key: "worldmap", Label: "nav.worldmap", URL: "/admin/worldmap", show: f.Map, confined: true},
			{Key: "alerts", Label: "nav.alerts", URL: "/admin/alerts", show: f.Alerts},
			{Key: "webhooks", Label: "nav.webhooks", URL: "/admin/webhooks", show: f.Stats || f.Alerts},
		}},
		{Key: "settings", Label: "nav.settings", Icon: "gear", Items: []NavItem{
			{Key: "settings", Label: "nav.settings", URL: "/admin/settings", show: f.Settings},
			{Key: "branding", Label: "nav.branding", URL: "/admin/branding", show: platform},
			{Key: "backups", Label: "nav.backups", URL: "/admin/backups", show: f.Backups},
			{Key: "dns_providers", Label: "nav.dns_providers", URL: "/admin/settings/dns-providers", show: f.DNSProviders},
			{Key: "npm_import", Label: "nav.npm_import", URL: "/admin/tools/npm-import", show: f.NPMImport},
			{Key: "deployment", Label: "nav.deployment", URL: "/admin/deployment", show: super},
			{Key: "legal", Label: "nav.legal", URL: "/admin/legal", show: platform},
		}},
	})
}

// navAreas drops what the admin may not open and marks the current page. An
// area opens on its first permitted page.
func navAreas(page string, confined bool, all []NavArea) []NavArea {
	key := page
	if parent, ok := navPageAlias[page]; ok {
		key = parent
	}
	out := make([]NavArea, 0, len(all))
	for _, a := range all {
		a.Items = slices.DeleteFunc(a.Items, func(i NavItem) bool {
			return !i.show || (confined && !i.confined)
		})
		if len(a.Items) == 0 {
			continue
		}
		a.URL = a.Items[0].URL
		for i := range a.Items {
			if a.Items[i].Key == key {
				a.Items[i].Active, a.Active = true, true
			}
		}
		out = append(out, a)
	}
	return out
}

// AreaTabs returns the sibling pages of a list page; nil on detail pages and in
// areas with a single page.
func (d baseAdminData) AreaTabs(page string) []NavItem {
	if _, detail := navPageAlias[page]; detail {
		return nil
	}
	for _, a := range d.Nav(page) {
		if a.Active && len(a.Items) > 1 {
			return a.Items
		}
	}
	return nil
}

// Can reports whether the admin has a link to url anywhere in the menu.
func (d baseAdminData) Can(url string) bool {
	for _, a := range d.Nav("") {
		for _, i := range a.Items {
			if i.URL == url {
				return true
			}
		}
	}
	return false
}

// BackURL is the page above the current one, "" on list pages.
func (d baseAdminData) BackURL() string {
	for i := len(d.Breadcrumbs) - 1; i >= 0; i-- {
		if u := d.Breadcrumbs[i].URL; u != "" {
			return u
		}
	}
	return ""
}
