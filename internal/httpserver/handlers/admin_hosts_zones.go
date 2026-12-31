package handlers

import (
	"context"
	"database/sql"
	"html/template"
	"net"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// admin_hosts_zones.go packs the Hosts list by registrable domain. Zones are
// computed on read, so there is nothing to migrate or keep in sync.

const (
	hostZonesPerPage = 20
	// hostZonePreview bounds one zone on the main list; the rest is behind
	// the zone's own page.
	hostZonePreview = 10
)

// hostZoneScanCap bounds the routes grouped per request, so a large install
// cannot grow memory without limit or run into the query timeout.
var hostZoneScanCap = 5000

// hostZone returns the registrable domain a host belongs to, or the cleaned
// host itself when it has none (IP, localhost, a bare public suffix).
func hostZone(domain string) string {
	host := strings.ToLower(strings.TrimSpace(domain))
	host = strings.TrimSuffix(strings.TrimPrefix(host, "*."), ".")
	// publicsuffix would happily turn 10.0.0.1 into "0.1".
	if net.ParseIP(host) != nil {
		return host
	}
	zone, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return zone
}

// hostLite is the part of a route needed to group and count the full result.
type hostLite struct {
	ID     int64
	Domain string
	Path   string
	Status string
}

// hostZoneGroup is one parent domain on the grouped list. Counts cover every
// matching host; Hosts holds only the rows shown on this page.
type hostZoneGroup struct {
	Name    string
	Total   int
	Active  int
	Failed  int
	Pending int
	Hosts   []hostRow
	QS      template.URL // filters + zone, for the zone's own page

	members []hostLite
}

// CanAdd reports whether a subdomain can be added below this zone.
func (z hostZoneGroup) CanAdd() bool { return routes.ValidDomain(z.Name) }

// Hidden is the number of matching hosts not shown on this page.
func (z hostZoneGroup) Hidden() int { return z.Total - len(z.Hosts) }

// groupHostZones packs hosts by zone: zones alphabetically, inside a zone the
// apex first, then by domain and path.
func groupHostZones(hosts []hostLite) []hostZoneGroup {
	byName := map[string]*hostZoneGroup{}
	for _, l := range hosts {
		name := hostZone(l.Domain)
		z := byName[name]
		if z == nil {
			z = &hostZoneGroup{Name: name}
			byName[name] = z
		}
		z.Total++
		switch l.Status {
		case "active":
			z.Active++
		case "failed":
			z.Failed++
		case "pending_dns", "dns_ok", "pending_ssl":
			z.Pending++
		}
		z.members = append(z.members, l)
	}
	zones := make([]hostZoneGroup, 0, len(byName))
	for _, z := range byName {
		sort.Slice(z.members, func(i, j int) bool {
			a, b := z.members[i], z.members[j]
			if a.Domain != b.Domain {
				if aApex, bApex := strings.EqualFold(a.Domain, z.Name), strings.EqualFold(b.Domain, z.Name); aApex != bApex {
					return aApex
				}
				return a.Domain < b.Domain
			}
			if a.Path != b.Path {
				return a.Path < b.Path
			}
			return a.ID < b.ID
		})
		zones = append(zones, *z)
	}
	sort.Slice(zones, func(i, j int) bool { return zones[i].Name < zones[j].Name })
	return zones
}

// loadHostZones fills d with the grouped list, or with the single zone in
// d.Zone. whereSQL must already carry the caller's client scope.
func (h *AdminHandlers) loadHostZones(ctx context.Context, db *sql.DB, d *hostsData, whereSQL string, args []any, seeAll bool) error {
	liteSQL, liteArgs := whereSQL, args
	if d.Zone != "" {
		// Narrow before the cap, or this zone's hosts could fall past it.
		cond, condArgs := zoneCond(d.Zone)
		liteSQL += " AND " + cond
		liteArgs = append(append([]any{}, args...), condArgs...)
	}
	lites, err := loadHostLites(ctx, db, liteSQL, liteArgs, hostZoneScanCap+1)
	if err != nil {
		return err
	}
	if len(lites) > hostZoneScanCap {
		d.Truncated, d.ScanCap = true, hostZoneScanCap
		lites = lites[:hostZoneScanCap]
	}
	zones := groupHostZones(lites)
	if d.Zone != "" {
		var match []hostZoneGroup
		for _, z := range zones {
			if z.Name == d.Zone {
				match = append(match, z)
			}
		}
		zones = match
		if len(zones) == 1 {
			d.Total = zones[0].Total
		}
		d.paginate(d.Total, hostsPageSize)
		for i := range zones {
			zones[i].members = pageOf(zones[i].members, d.Page, d.PageSize)
		}
	} else {
		d.Total = len(lites)
		if d.Truncated {
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) `+hostsFromSQL+` WHERE `+whereSQL, args...).Scan(&d.Total); err != nil {
				return err
			}
		}
		d.ZoneTotal = len(zones)
		d.paginate(len(zones), hostZonesPerPage)
		zones = pageOf(zones, d.Page, d.PageSize)
		for i := range zones {
			zones[i].members = pageOf(zones[i].members, 1, hostZonePreview)
		}
	}

	var ids []any
	for _, z := range zones {
		for _, l := range z.members {
			ids = append(ids, l.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rowArgs := append(append([]any{}, args...), ids...)
	d.Hosts, err = h.loadHostRows(ctx, db, whereSQL+" AND r.id IN ("+placeholders(len(ids))+")", rowArgs, seeAll)
	if err != nil {
		return err
	}
	byID := make(map[int64]hostRow, len(d.Hosts))
	for _, hr := range d.Hosts {
		byID[hr.RouteID] = hr
	}
	for i := range zones {
		zones[i].QS = d.filterQS(zones[i].Name, "")
		for _, l := range zones[i].members {
			// A route may disappear between the two queries.
			if hr, ok := byID[l.ID]; ok {
				zones[i].Hosts = append(zones[i].Hosts, hr)
			}
		}
	}
	d.Zones = zones
	return nil
}

// zoneCond is a SQL superset of hostZone(domain) == zone; the exact match
// stays in Go.
func zoneCond(zone string) (string, []any) {
	// The pattern must end at the zone: lookalikes would eat into the cap.
	p := strings.TrimSuffix(strings.TrimPrefix(store.LikeContains(zone), "%"), "%")
	like := "r.domain LIKE ? " + store.LikeEscapeBackslash()
	return "(" + like + " OR " + like + ")", []any{p, "%." + p}
}

// loadHostLites returns at most limit routes, most recently changed first.
func loadHostLites(ctx context.Context, db *sql.DB, whereSQL string, args []any, limit int) ([]hostLite, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT r.id, r.domain, COALESCE(r.path_prefix,''), r.status `+hostsFromSQL+` WHERE `+whereSQL+
			` ORDER BY r.updated_at DESC, r.id DESC LIMIT ?`, append(append([]any{}, args...), limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []hostLite
	for rows.Next() {
		var l hostLite
		if err := rows.Scan(&l.ID, &l.Domain, &l.Path, &l.Status); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// pageOf returns the 1-based page of s.
func pageOf[T any](s []T, page, size int) []T {
	from := min((page-1)*size, len(s))
	return s[from:min(from+size, len(s))]
}
