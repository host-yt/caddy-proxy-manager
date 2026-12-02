package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/accesslog"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
	_ "modernc.org/sqlite"
)

func TestParseHostStatsParams(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		t.Skip("no tzdata")
	}
	now := time.Date(2026, 3, 29, 15, 0, 0, 0, loc) // DST switch day (23h)
	day := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, loc) }

	cases := []struct {
		name       string
		q          string
		start, end time.Time
		rng        string
	}{
		{"default today", "", day(2026, 3, 29), day(2026, 3, 30), "today"},
		{"month", "range=month", day(2026, 3, 1), day(2026, 4, 1), "month"},
		{"custom inclusive", "range=custom&from=2026-01-10&to=2026-01-12", day(2026, 1, 10), day(2026, 1, 13), "custom"},
		{"custom swapped", "range=custom&from=2026-01-12&to=2026-01-10", day(2026, 1, 10), day(2026, 1, 13), "custom"},
		{"custom bad date", "range=custom&from=2026-13-01&to=x", day(2026, 3, 29), day(2026, 3, 30), "today"},
		{"custom span capped", "range=custom&from=2020-01-01&to=2026-01-01", day(2025, 1, 1), day(2026, 1, 2), "custom"},
		{"junk range", "range=forever", day(2026, 3, 29), day(2026, 3, 30), "today"},
	}
	for _, c := range cases {
		v, _ := url.ParseQuery(c.q)
		p := parseHostStatsParams(v, now, loc)
		if !p.start.Equal(c.start) || !p.end.Equal(c.end) || p.Range != c.rng {
			t.Errorf("%s: got %s..%s %s, want %s..%s %s", c.name, p.start, p.end, p.Range, c.start, c.end, c.rng)
		}
	}
	if got := parseHostStatsParams(url.Values{}, now, loc).end.Sub(day(2026, 3, 29)); got != 23*time.Hour {
		t.Errorf("DST day length %v, want 23h", got)
	}

	v, _ := url.ParseQuery("sort=evil;DROP&dir=sideways&page=-3&node=abc&q=" + strings.Repeat("x", 300))
	p := parseHostStatsParams(v, now, loc)
	if p.Sort != "requests" || p.Dir != "desc" || p.Page != 1 || p.Node != 0 || len(p.Q) != hostStatsMaxQ {
		t.Errorf("bad params not normalised: %+v", p)
	}
	v, _ = url.ParseQuery("sort=domain")
	if p := parseHostStatsParams(v, now, loc); p.Dir != "asc" {
		t.Errorf("domain sort default dir = %q, want asc", p.Dir)
	}
}

// hostStatsFixture seeds two clients, two nodes, three routes (one fanned out
// to both nodes) and rollups around the period edges.
type hostStatsFixture struct {
	sfx        string
	clients    [2]int64
	nodes      [2]int64
	rA, rB, rC int64
	start, end time.Time
}

func seedHostStats(t *testing.T, db *sql.DB) hostStatsFixture {
	t.Helper()
	ctx := context.Background()
	f := hostStatsFixture{sfx: fmt.Sprintf("hs%d", time.Now().UnixNano())}
	exec := func(q string, args ...any) int64 {
		t.Helper()
		res, err := db.ExecContext(ctx, q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	for i := range 2 {
		uid := exec(`INSERT INTO users (email, password_hash, role) VALUES (?, 'x', 'client')`, fmt.Sprintf("%s-%d@example.test", f.sfx, i))
		f.clients[i] = exec(`INSERT INTO clients (user_id) VALUES (?)`, uid)
		f.nodes[i] = exec(`INSERT INTO caddy_nodes (name, api_url, public_hostname, node_group_id) VALUES (?, 'http://127.0.0.1:1', 'n.example', 1)`,
			fmt.Sprintf("%s-n%d", f.sfx, i))
	}
	svc := func(cid int64) int64 {
		return exec(`INSERT INTO services (client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		             VALUES (?, 'hs', '10.0.0.1', 1, 2, 1, 1)`, cid)
	}
	s0, s1 := svc(f.clients[0]), svc(f.clients[1])
	route := func(sid, node int64, name string) int64 {
		return exec(`INSERT INTO routes (service_id, caddy_node_id, domain, upstream_port, status) VALUES (?, ?, ?, 80, 'active')`,
			sid, node, name+"."+f.sfx+".test")
	}
	f.rA = route(s0, f.nodes[0], "alpha")
	f.rB = route(s0, f.nodes[0], "bravo")
	f.rC = route(s1, f.nodes[1], "charlie")
	exec(`INSERT INTO route_node_assignments (route_id, node_id) VALUES (?, ?)`, f.rA, f.nodes[1])

	f.start = time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
	f.end = f.start.AddDate(0, 0, 1)
	roll := func(rid int64, at time.Time, reqs, bresp, breq int64) {
		exec(`INSERT INTO log_rollups (route_id, bucket_start, requests, bytes_resp, bytes_req) VALUES (?, ?, ?, ?, ?)`,
			rid, at, reqs, bresp, breq)
	}
	roll(f.rA, f.start, 10, 1000, 100)                 // exactly at from: included
	roll(f.rA, f.start.Add(5*time.Hour), 5, 500, 50)   // inside
	roll(f.rA, f.end, 999, 999999, 9999)               // exactly at to: excluded
	roll(f.rA, f.start.Add(-time.Hour), 999, 999, 999) // before: excluded
	roll(f.rB, f.start.Add(23*time.Hour), 3, 9000, 10) // last bucket: included
	roll(f.rC, f.start.Add(time.Hour), 1, 10, 1)

	t.Cleanup(func() {
		ids := []any{f.rA, f.rB, f.rC}
		_, _ = db.ExecContext(ctx, `DELETE FROM log_rollups WHERE route_id IN (?,?,?)`, ids...)
		_, _ = db.ExecContext(ctx, `DELETE FROM host_access_log WHERE route_id IN (?,?,?)`, ids...)
		_, _ = db.ExecContext(ctx, `DELETE FROM route_node_assignments WHERE route_id IN (?,?,?)`, ids...)
		_, _ = db.ExecContext(ctx, `DELETE FROM routes WHERE id IN (?,?,?)`, ids...)
		_, _ = db.ExecContext(ctx, `DELETE FROM services WHERE id IN (?,?)`, s0, s1)
		_, _ = db.ExecContext(ctx, `DELETE FROM caddy_nodes WHERE id IN (?,?)`, f.nodes[0], f.nodes[1])
		_, _ = db.ExecContext(ctx, `DELETE FROM clients WHERE id IN (?,?)`, f.clients[0], f.clients[1])
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email LIKE ?`, f.sfx+"-%")
	})
	return f
}

func runHostStatsCases(t *testing.T, db *sql.DB) {
	f := seedHostStats(t, db)
	h := &AdminHandlers{Logger: slog.Default()}
	ctx := context.Background()
	base := hostStatsParams{Range: "custom", Sort: "requests", Dir: "desc", Q: f.sfx, Page: 1, start: f.start, end: f.end}

	v := h.hostStats(ctx, db, base, dashScope{})
	if v.Err {
		t.Fatal("query error")
	}
	if v.Matching != 3 || len(v.Rows) != 3 {
		t.Fatalf("matching=%d rows=%d, want 3", v.Matching, len(v.Rows))
	}
	got := map[int64]hostStatsRow{}
	for _, r := range v.Rows {
		got[r.RouteID] = r
	}
	if a := got[f.rA]; a.Requests != 15 || a.BytesResp != 1500 || a.BytesReq != 150 {
		t.Errorf("alpha boundary aggregation wrong: %+v", a)
	}
	if b := got[f.rB]; b.Requests != 3 || b.BytesResp != 9000 {
		t.Errorf("bravo last bucket missing: %+v", b)
	}
	if v.Rows[0].RouteID != f.rA || v.Rows[2].RouteID != f.rC {
		t.Errorf("requests desc order wrong: %v", []int64{v.Rows[0].RouteID, v.Rows[1].RouteID, v.Rows[2].RouteID})
	}
	if v.Requests != "19" {
		t.Errorf("total requests %q, want 19", v.Requests)
	}

	p := base
	p.Sort, p.Dir = "bandwidth", "desc"
	if v := h.hostStats(ctx, db, p, dashScope{}); v.Rows[0].RouteID != f.rB {
		t.Errorf("bandwidth desc should lead with bravo, got %d", v.Rows[0].RouteID)
	}
	p.Dir = "asc"
	if v := h.hostStats(ctx, db, p, dashScope{}); v.Rows[0].RouteID != f.rC {
		t.Errorf("bandwidth asc should lead with charlie, got %d", v.Rows[0].RouteID)
	}

	p = base
	p.Q = "charlie." + f.sfx
	if v := h.hostStats(ctx, db, p, dashScope{}); v.Matching != 1 || v.Rows[0].RouteID != f.rC {
		t.Errorf("search: matching=%d", v.Matching)
	}
	p.Q = "%"
	if v := h.hostStats(ctx, db, p, dashScope{}); v.Matching != 0 {
		t.Errorf("LIKE wildcard not escaped: matching=%d", v.Matching)
	}

	// Node 1 serves charlie directly and alpha via fan-out.
	p = base
	p.Node = f.nodes[1]
	v = h.hostStats(ctx, db, p, dashScope{})
	if v.Node != f.nodes[1] || v.Matching != 2 {
		t.Errorf("node filter: node=%d matching=%d, want 2", v.Node, v.Matching)
	}
	p.Node = 1 << 40 // unknown node -> ignored
	if v := h.hostStats(ctx, db, p, dashScope{}); v.Node != 0 || v.Matching != 3 {
		t.Errorf("unknown node must fall back to all: node=%d matching=%d", v.Node, v.Matching)
	}

	if v := h.hostStats(ctx, db, base, dashScope{scoped: true, ids: f.clients[1:]}); v.Matching != 1 || v.Rows[0].RouteID != f.rC || v.Requests != "1" {
		t.Errorf("scoped admin leak: matching=%d", v.Matching)
	}
	if v := h.hostStats(ctx, db, base, dashScope{scoped: true}); v.Matching != 0 {
		t.Errorf("empty scope must see nothing: %d", v.Matching)
	}

	p = base
	p.Page = 99
	if v := h.hostStats(ctx, db, p, dashScope{}); v.Page != 1 || v.PrevURL != "" || v.NextURL != "" {
		t.Errorf("page not clamped: %d", v.Page)
	}
	if !strings.HasSuffix(v.SortReq, "#hosts") || !strings.Contains(v.SortReq, "dir=asc") {
		t.Errorf("sort toggle url: %s", v.SortReq)
	}

	// Rows written by the real ingest path (non-UTC timestamps, driver time
	// encoding) must compare against the report bounds the same way.
	ist := time.FixedZone("IST", 5*3600+1800)
	ing := accesslog.New(func() *sql.DB { return db }, 0)
	for _, e := range []struct {
		at    time.Time
		bytes int64
	}{
		{f.start.Add(7 * time.Minute), 100}, // first bucket: in
		{f.end.Add(-time.Minute), 200},      // last bucket: in
		{f.end.Add(2 * time.Minute), 4000},  // next day: out
		{f.start.Add(-time.Minute), 8000},   // previous day: out
	} {
		if err := ing.Insert(ctx, accesslog.Entry{RouteID: f.rC, TS: e.at.In(ist), Method: "GET", URI: "/",
			Status: 200, RemoteIP: "192.0.2.1", BytesResp: e.bytes, BytesReq: 1, Proto: "HTTP/1.1"}); err != nil {
			t.Fatalf("ingest: %v", err)
		}
	}
	p = base
	p.Q = "charlie." + f.sfx
	v = h.hostStats(ctx, db, p, dashScope{})
	if len(v.Rows) != 1 || v.Rows[0].Requests != 3 || v.Rows[0].BytesResp != 310 || v.Rows[0].BytesReq != 3 {
		t.Errorf("ingest-path rollups mis-bounded: %+v", v.Rows)
	}
}

func TestHostStatsSQLite(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "hpg.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	runHostStatsCases(t, db)
}

func TestHostStatsMySQL(t *testing.T) {
	db := openTestDBHandlers(t)
	db.SetMaxOpenConns(1)
	defer db.Close()
	if _, err := db.Exec("SET FOREIGN_KEY_CHECKS=0"); err != nil {
		t.Fatal(err)
	}
	runHostStatsCases(t, db)
}

func TestStatsRenderHostsTab(t *testing.T) {
	tpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatalf("load admin templates: %v", err)
	}
	p := parseHostStatsParams(url.Values{"range": {"month"}, "q": {"<x>"}}, time.Now(), time.UTC)
	hv := hostStatsView{hostStatsParams: p, MultiNode: true, Pages: 2, Matching: 51,
		Nodes:   []hostStatsNode{{ID: 1, Name: "edge-1"}, {ID: 2, Name: "edge-2"}},
		Rows:    []hostStatsRow{{RouteID: 7, Domain: "a.example", Status: "disabled", RequestsH: "3"}},
		NextURL: p.url(p.Sort, p.Dir, 2)}
	var buf bytes.Buffer
	if err := tpls.Render(&buf, "stats", statsData{baseAdminData: baseAdminData{Role: "admin", CSPNonce: "n"}, Hosts: hv, HostsTab: true}); err != nil {
		t.Fatalf("render stats: %v", err)
	}
	html := buf.String()
	for _, want := range []string{`data-default="hosts"`, `data-pane="hosts"`, `/admin/hosts/7/edit`, `All nodes`, `page=2`, `&lt;x&gt;`} {
		if !strings.Contains(html, want) {
			t.Errorf("rendered stats missing %q", want)
		}
	}
}
