package handlers

import (
	"context"
	"database/sql"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// Per-host traffic report on /admin/stats (#169), built from log_rollups
// (complete per-request counters; host_access_log is capped per route).

const (
	hostStatsPageSize = 50
	hostStatsMaxDays  = 366
	hostStatsMaxQ     = 100
)

// hostStatsParams is the validated ?range,from,to,sort,dir,q,node,page set.
type hostStatsParams struct {
	Range string // today | month | custom
	From  string // YYYY-MM-DD in display TZ (inclusive)
	To    string // YYYY-MM-DD in display TZ (inclusive)
	Sort  string // requests | bandwidth | domain
	Dir   string // asc | desc
	Q     string
	Node  int64
	Page  int

	start, end time.Time // [start,end) in loc
}

// parseHostStatsParams validates query params; anything bad falls back to a default.
func parseHostStatsParams(v url.Values, now time.Time, loc *time.Location) hostStatsParams {
	p := hostStatsParams{Range: v.Get("range"), Sort: v.Get("sort"), Dir: v.Get("dir")}
	now = now.In(loc)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)

	switch p.Range {
	case "month":
		p.start = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, loc)
		p.end = p.start.AddDate(0, 1, 0)
	case "custom":
		from, errF := time.ParseInLocation("2006-01-02", v.Get("from"), loc)
		to, errT := time.ParseInLocation("2006-01-02", v.Get("to"), loc)
		if errF != nil || errT != nil {
			p.Range, p.start, p.end = "today", today, today.AddDate(0, 0, 1)
			break
		}
		if from.After(to) {
			from, to = to, from
		}
		if to.Sub(from) > hostStatsMaxDays*24*time.Hour {
			from = to.AddDate(0, 0, -(hostStatsMaxDays - 1))
		}
		p.start, p.end = from, to.AddDate(0, 0, 1)
	default:
		p.Range, p.start, p.end = "today", today, today.AddDate(0, 0, 1)
	}
	p.From = p.start.Format("2006-01-02")
	p.To = p.end.AddDate(0, 0, -1).Format("2006-01-02")

	if p.Sort != "bandwidth" && p.Sort != "domain" {
		p.Sort = "requests"
	}
	if p.Dir != "asc" && p.Dir != "desc" {
		p.Dir = "desc"
		if p.Sort == "domain" {
			p.Dir = "asc"
		}
	}
	p.Q = strings.TrimSpace(v.Get("q"))
	if r := []rune(p.Q); len(r) > hostStatsMaxQ {
		p.Q = string(r[:hostStatsMaxQ])
	}
	if n, err := strconv.ParseInt(v.Get("node"), 10, 64); err == nil && n > 0 {
		p.Node = n
	}
	if n, err := strconv.Atoi(v.Get("page")); err == nil && n > 1 {
		p.Page = n
	} else {
		p.Page = 1
	}
	return p
}

// url renders the params as a /admin/stats link landing on the hosts tab.
func (p hostStatsParams) url(sort, dir string, page int) string {
	v := url.Values{}
	v.Set("range", p.Range)
	if p.Range == "custom" {
		v.Set("from", p.From)
		v.Set("to", p.To)
	}
	v.Set("sort", sort)
	v.Set("dir", dir)
	if p.Q != "" {
		v.Set("q", p.Q)
	}
	if p.Node > 0 {
		v.Set("node", strconv.FormatInt(p.Node, 10))
	}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	return "/admin/stats?" + v.Encode() + "#hosts"
}

type hostStatsRow struct {
	RouteID     int64
	Domain      string
	PathPrefix  string
	Status      string
	Requests    int64
	BytesResp   int64
	BytesReq    int64
	RequestsH   string
	BytesRespH  string
	BytesReqH   string
	BytesTotalH string
}

type hostStatsNode struct {
	ID   int64
	Name string
}

// hostStatsView is the template payload for the Hosts tab.
type hostStatsView struct {
	hostStatsParams
	TZ        string
	TZHalfHr  bool // display zone not on a whole-hour UTC offset
	Nodes     []hostStatsNode
	MultiNode bool
	Rows      []hostStatsRow
	Matching  int
	Pages     int
	Requests  string
	BytesResp string
	BytesReq  string
	BytesTot  string
	PrevURL   string
	NextURL   string
	SortReq   string // header links: toggle dir when already sorted by it
	SortBw    string
	SortDom   string
	Err       bool
}

// hostStatsWhere builds the shared FROM/WHERE for rows + totals.
func hostStatsWhere(p hostStatsParams, sc dashScope) (string, []any) {
	// UTC hour-floored so bucket_start (UTC, hour-truncated) compares exactly.
	from := p.start.UTC().Truncate(time.Hour)
	to := p.end.UTC().Truncate(time.Hour)
	q := ` FROM routes r
	 LEFT JOIN (SELECT route_id, SUM(requests) AS requests, SUM(bytes_resp) AS bytes_resp,
	                   SUM(COALESCE(bytes_req,0)) AS bytes_req
	              FROM log_rollups WHERE bucket_start >= ? AND bucket_start < ?
	             GROUP BY route_id) lr ON lr.route_id = r.id
	 WHERE 1=1`
	args := []any{from, to}
	if p.Q != "" {
		q += ` AND r.domain LIKE ? ` + store.LikeEscapeBackslash()
		args = append(args, store.LikeContains(p.Q))
	}
	if p.Node > 0 {
		// Fan-out routes count under every node they are assigned to;
		// log_rollups has no node column, so traffic is not split per node.
		q += ` AND (r.caddy_node_id = ? OR EXISTS (SELECT 1 FROM route_node_assignments rna
		          WHERE rna.route_id = r.id AND rna.node_id = ?))`
		args = append(args, p.Node, p.Node)
	}
	if sc.scoped {
		cond, cargs := sc.cond("s.client_id")
		q += ` AND r.service_id IN (SELECT s.id FROM services s WHERE 1=1` + cond + `)`
		args = append(args, cargs...)
	}
	return q, args
}

// hostStats runs the per-host aggregation: one paged row query plus one
// totals query over the whole filtered set. Driven from routes so each route
// is a PK (route_id, bucket_start) range seek - no extra index needed.
func (h *AdminHandlers) hostStats(ctx context.Context, db *sql.DB, p hostStatsParams, sc dashScope) hostStatsView {
	v := hostStatsView{hostStatsParams: p}
	v.TZ = p.start.Location().String()
	if _, off := p.start.Zone(); off%3600 != 0 {
		v.TZHalfHr = true
	}

	v.Nodes = hostStatsNodes(ctx, db)
	v.MultiNode = len(v.Nodes) > 1
	known := false
	for _, n := range v.Nodes {
		known = known || n.ID == p.Node
	}
	if !v.MultiNode || !known {
		v.Node = 0
		p.Node = 0
	}

	where, args := hostStatsWhere(p, sc)
	var reqs, bresp, breq int64
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT r.id), COALESCE(SUM(lr.requests),0), COALESCE(SUM(lr.bytes_resp),0),
		        COALESCE(SUM(COALESCE(lr.bytes_req,0)),0)`+where, args...).
		Scan(&v.Matching, &reqs, &bresp, &breq); err != nil {
		h.Logger.Warn("stats hosts totals", "err", err)
		v.Err = true
	}
	v.Requests = humanInt(nonNeg(reqs))
	v.BytesResp = humanBytes(nonNeg(bresp))
	v.BytesReq = humanBytes(nonNeg(breq))
	v.BytesTot = humanBytes(nonNeg(bresp + breq))

	v.Pages = max(1, (v.Matching+hostStatsPageSize-1)/hostStatsPageSize)
	v.Page = min(p.Page, v.Pages)

	order := map[string]string{"requests": "reqs", "bandwidth": "btot", "domain": "r.domain"}[p.Sort]
	dir := " DESC"
	if p.Dir == "asc" {
		dir = " ASC"
	}
	// order/dir are whitelisted fragments; every value is a bind arg.
	q := `SELECT r.id, r.domain, COALESCE(r.path_prefix,''), r.status,
		        COALESCE(SUM(lr.requests),0) AS reqs,
		        COALESCE(SUM(lr.bytes_resp),0) AS bresp,
		        COALESCE(SUM(COALESCE(lr.bytes_req,0)),0) AS breq,
		        COALESCE(SUM(lr.bytes_resp),0) + COALESCE(SUM(COALESCE(lr.bytes_req,0)),0) AS btot` + where + `
		 GROUP BY r.id, r.domain, r.path_prefix, r.status
		 ORDER BY ` + order + dir + `, r.path_prefix ASC, r.id ASC
		 LIMIT ? OFFSET ?`
	rows, err := hostStatsRows(ctx, db, q, append(args, hostStatsPageSize, (v.Page-1)*hostStatsPageSize)...)
	if err != nil {
		h.Logger.Warn("stats hosts rows", "err", err)
		v.Err = true
	}
	v.Rows = rows

	pp := v.hostStatsParams
	if v.Page > 1 {
		v.PrevURL = pp.url(pp.Sort, pp.Dir, v.Page-1)
	}
	if v.Page < v.Pages {
		v.NextURL = pp.url(pp.Sort, pp.Dir, v.Page+1)
	}
	toggle := func(col, def string) string {
		if pp.Sort == col {
			return pp.url(col, map[string]string{"asc": "desc", "desc": "asc"}[pp.Dir], 1)
		}
		return pp.url(col, def, 1)
	}
	v.SortReq = toggle("requests", "desc")
	v.SortBw = toggle("bandwidth", "desc")
	v.SortDom = toggle("domain", "asc")
	return v
}

func hostStatsNodes(ctx context.Context, db *sql.DB) []hostStatsNode {
	rows, err := db.QueryContext(ctx, `SELECT id, name FROM caddy_nodes ORDER BY name, id`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []hostStatsNode
	for rows.Next() {
		var n hostStatsNode
		if rows.Scan(&n.ID, &n.Name) == nil {
			out = append(out, n)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

func hostStatsRows(ctx context.Context, db *sql.DB, q string, args ...any) ([]hostStatsRow, error) {
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []hostStatsRow
	for rows.Next() {
		var row hostStatsRow
		var btot int64
		if err := rows.Scan(&row.RouteID, &row.Domain, &row.PathPrefix, &row.Status,
			&row.Requests, &row.BytesResp, &row.BytesReq, &btot); err != nil {
			return nil, err
		}
		row.RequestsH = humanInt(nonNeg(row.Requests))
		row.BytesRespH = humanBytes(nonNeg(row.BytesResp))
		row.BytesReqH = humanBytes(nonNeg(row.BytesReq))
		row.BytesTotalH = humanBytes(nonNeg(btot))
		out = append(out, row)
	}
	return out, rows.Err()
}

// nonNeg converts a SUM() result (never negative) for the human formatters.
func nonNeg(n int64) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}
