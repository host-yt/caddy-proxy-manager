package wafevents

import (
	"context"
	"database/sql"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func TestPrunePerNode(t *testing.T) {
	for _, tc := range []struct {
		name  string
		route sql.NullInt64
		keep  int
	}{
		{"unattributed", sql.NullInt64{}, maxUnattributed},
		{"shared route", sql.NullInt64{Int64: 7, Valid: true}, maxPerRoute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "events.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			st := New(func() *sql.DB { return db })
			if _, err := db.Exec(`INSERT INTO waf_events (node_id, route_id, ts) VALUES
				(NULL, ?, CURRENT_TIMESTAMP), (2, ?, CURRENT_TIMESTAMP),
				(1, 8, CURRENT_TIMESTAMP), (1, ?, '2099-01-01 00:00:00')`, tc.route, tc.route, tc.route); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`WITH RECURSIVE seq(i) AS (
				SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i < ?
			) INSERT INTO waf_events (node_id, route_id, ts)
			  SELECT 1, ?, CURRENT_TIMESTAMP FROM seq`, tc.keep, tc.route); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := st.Prune(context.Background(), sql.NullInt64{Int64: 1, Valid: true}, tc.route); err != nil {
					t.Fatal(err)
				}
			}
			var n, future int
			if err := db.QueryRow(`SELECT COUNT(*), SUM(ts > CURRENT_TIMESTAMP) FROM waf_events`).Scan(&n, &future); err != nil {
				t.Fatal(err)
			}
			if n != tc.keep+3 || future != 0 {
				t.Fatalf("rows = %d, future = %d, want %d and 0", n, future, tc.keep+3)
			}
		})
	}
}

func TestPruneOrphans(t *testing.T) {
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "orphans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// Node 1 anchors the route, 2 is a fan-out peer, 3 used to serve it,
	// and nodes 4 and 5 have been deleted. Keep live rows older than all
	// orphan rows to catch any accidental sharing of the cutoff.
	for _, q := range []string{
		`PRAGMA foreign_keys = OFF`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id) VALUES
		 (1, 'anchor', 'http://a', 1), (2, 'peer', 'http://b', 1), (3, 'former', 'http://c', 1)`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, status, domain_verified)
		 VALUES (7, 1, 1, 'shop.example', 10001, 'active', 1)`,
		`INSERT INTO route_node_assignments (route_id, node_id) VALUES (7, 2)`,
		`INSERT INTO waf_events (node_id, route_id, ts, rule_id) VALUES
		 (1, 7, CURRENT_TIMESTAMP, 'keep'), (2, 7, CURRENT_TIMESTAMP, 'keep'),
		 (3, NULL, CURRENT_TIMESTAMP, 'keep'), (NULL, 7, CURRENT_TIMESTAMP, 'keep'),
		 (3, 7, CURRENT_TIMESTAMP, 'old'), (4, 7, CURRENT_TIMESTAMP, 'old'),
		 (5, NULL, CURRENT_TIMESTAMP, 'old')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`WITH RECURSIVE seq(i) AS (
		SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i < ?
	) INSERT INTO waf_events (node_id, route_id, ts, rule_id)
	  SELECT 3 + i%2, 7, CURRENT_TIMESTAMP, 'route' FROM seq WHERE i <= ?
	  UNION ALL SELECT 4, NULL, CURRENT_TIMESTAMP, 'unmatched' FROM seq`, maxUnattributed, maxPerRoute); err != nil {
		t.Fatal(err)
	}
	st := New(func() *sql.DB { return db })
	if err := st.PruneOrphans(context.Background()); err != nil {
		t.Fatal(err)
	}
	for rule, want := range map[string]int{"keep": 4, "old": 0, "route": maxPerRoute, "unmatched": maxUnattributed} {
		var got int
		if err := db.QueryRow("SELECT COUNT(*) FROM waf_events WHERE rule_id = ?", rule).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s rows = %d, want %d", rule, got, want)
		}
	}
}
