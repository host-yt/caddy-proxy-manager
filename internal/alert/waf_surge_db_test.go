package alert

import (
	"context"
	"testing"
)

func TestWAFSurgeIgnoresUnattributedAndFutureEvents(t *testing.T) {
	db := openAlertDB(t)
	for _, q := range []string{
		`PRAGMA foreign_keys = OFF`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, status)
		 VALUES (7, 1, 1, 'shop.example', 10001, 'active')`,
		`WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i < 50)
		 INSERT INTO waf_events (route_id, host, action, ts)
		 SELECT NULL, 'shop.example', 'blocked', CURRENT_TIMESTAMP FROM seq
		 UNION ALL SELECT 7, 'alias.example', 'blocked', datetime('now', '+1 day') FROM seq
		 UNION ALL SELECT 99, 'old.example', 'blocked', CURRENT_TIMESTAMP FROM seq`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if got := wafAttackSurge(context.Background(), db, Config{}); len(got) != 0 {
		t.Fatalf("unexpected alerts: %+v", got)
	}
}

func TestWAFSurgeGroupsByRoute(t *testing.T) {
	db := openAlertDB(t)
	for _, q := range []string{
		`PRAGMA foreign_keys = OFF`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, status)
		 VALUES (7, 1, 1, 'shop.example', 10001, 'active')`,
		`INSERT INTO waf_events (route_id, host, action, ts) VALUES
		 (7, 'SHOP.example:443', 'blocked', CURRENT_TIMESTAMP),
		 (7, 'a.shop.example', 'blocked', CURRENT_TIMESTAMP),
		 (7, 'b.shop.example', 'blocked', CURRENT_TIMESTAMP),
		 (7, 'shop.example', 'detected', CURRENT_TIMESTAMP),
		 (NULL, 'shop.example', 'blocked', CURRENT_TIMESTAMP)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	got := wafAttackSurge(context.Background(), db, Config{WAFSurgeThreshold: 3})
	if len(got) != 1 || got[0].Title != "WAF attack surge on shop.example" || got[0].Labels["blocks"] != "3" {
		t.Fatalf("alerts = %+v", got)
	}
	if host := got[0].Labels["host"]; host != "shop.example" {
		t.Errorf("webhook host = %q, want route domain shop.example", host)
	}
	if key := dedupeKey(got[0]); key != "waf_attack_surge|route_id=7" {
		t.Errorf("cooldown key = %q", key)
	}

	e := &Evaluator{}
	cfg := Config{WAFSurgeThreshold: 3, CooldownSeconds: 1800}
	e.dispatch(t.Context(), db, cfg, got[0])
	for _, q := range []string{
		"UPDATE routes SET domain='renamed.example' WHERE id=7",
		"UPDATE routes SET route_binding=hex(randomblob(16)) WHERE id=7",
		"UPDATE routes SET route_binding=hex(randomblob(16)) WHERE id=7",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
		alerts := wafAttackSurge(t.Context(), db, cfg)
		if len(alerts) != 1 {
			t.Fatalf("alerts = %+v", alerts)
		}
		e.dispatch(t.Context(), db, cfg, alerts[0])
	}
	if n := countAlertLog(t, db, "waf_attack_surge"); n != 3 {
		t.Fatalf("got %d alerts, want one per binding", n)
	}
}
