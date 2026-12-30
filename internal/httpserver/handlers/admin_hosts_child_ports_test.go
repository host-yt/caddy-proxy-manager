package handlers

import (
	"net/url"
	"strings"
	"testing"
)

func TestHostsUpdate_PoolLimitPreservesStoredMembers(t *testing.T) {
	db := mtlsTLSEditDB(t)
	form := baseEditForm()
	for range 50 {
		form.Add("upstream_host[]", "10.9.9.8")
		form.Add("upstream_port[]", "10050")
	}
	if out := postHostEdit(t, db, form); strings.Contains(out, "err=") {
		t.Fatalf("pool at limit: %s", out)
	}
	form.Add("upstream_host[]", "10.9.9.7")
	form.Add("upstream_port[]", "10051")
	if out := postHostEdit(t, db, form); !strings.Contains(out, "maximum+50+additional+backends") {
		t.Fatalf("oversized pool: %s", out)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM route_upstreams WHERE route_id = 7").Scan(&count); err != nil || count != 50 {
		t.Fatalf("stored pool: count=%d err=%v", count, err)
	}
}

// A scoped editor's extra pool members and proxy location rules are dial
// targets like the primary port, so they must stay inside the service's port
// allocation (10000-20000 in the fixture). Targets already stored on the route
// and platform-admin edits are left as they were.
func TestHostsUpdate_ChildPortsBoundByServiceAllocation(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role, is_restricted) VALUES (2, 'scoped@b.c', 'x', 'admin', 1)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (2, 1)`,
		`UPDATE plans SET path_routing_enabled = 1`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	pool := func(host, port, enabled string) url.Values {
		f := baseEditForm()
		f.Set("upstream_host[]", host)
		f.Set("upstream_port[]", port)
		f.Set("upstream_enabled[]", enabled)
		return f
	}
	loc := func(port string) url.Values {
		f := baseEditForm()
		f.Set("loc_path[]", "/admin/*")
		f.Set("loc_action[]", "proxy")
		f.Set("loc_upstream_host[]", "10.9.9.9")
		f.Set("loc_upstream_port[]", port)
		return f
	}
	const (
		poolAt8080 = `SELECT COUNT(*) FROM route_upstreams WHERE route_id = 7 AND port = 8080`
		locAt8080  = `SELECT COUNT(*) FROM route_location_rules WHERE route_id = 7 AND upstream_port = 8080`
	)
	count := func(query string) int {
		var n int
		if err := db.QueryRow(query).Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
		return n
	}
	const refused = "port+not+in+allowed+range"

	if out := postHostEditScoped(t, db, pool("10.9.9.9", "8080", "1")); !strings.Contains(out, refused) {
		t.Errorf("out-of-range pool member: got %q, want refusal", out)
	}
	if out := postHostEditScoped(t, db, loc("8080")); !strings.Contains(out, refused) {
		t.Errorf("out-of-range location target: got %q, want refusal", out)
	}
	if count(poolAt8080)+count(locAt8080) != 0 {
		t.Fatal("refused child target was stored")
	}
	if out := postHostEditScoped(t, db, pool("10.9.9.9", "10050", "1")); strings.Contains(out, refused) {
		t.Errorf("in-range pool member refused: %q", out)
	}
	if out := postHostEditScoped(t, db, pool("10.9.9.9", "8080", "0")); strings.Contains(out, refused) {
		t.Errorf("disabled pool member refused: %q", out)
	}
	// Stored disabled, it is still not grandfathered: enabling it is a new target.
	if out := postHostEditScoped(t, db, pool("10.9.9.9", "8080", "1")); !strings.Contains(out, refused) {
		t.Errorf("enabling a stored disabled out-of-range member: got %q, want refusal", out)
	}

	// Platform admin may still add it; the scoped editor can then save the
	// route unchanged, but cannot repoint that grandfathered port elsewhere.
	if out := postHostEdit(t, db, pool("10.9.9.9", "8080", "1")); strings.Contains(out, refused) {
		t.Fatalf("platform admin refused: %q", out)
	}
	if count(poolAt8080) != 1 {
		t.Fatal("platform admin's pool member not stored")
	}
	if out := postHostEditScoped(t, db, pool("10.9.9.9", "8080", "1")); strings.Contains(out, refused) {
		t.Errorf("unchanged stored pool member refused: %q", out)
	}
	if out := postHostEditScoped(t, db, pool("10.9.9.10", "8080", "1")); !strings.Contains(out, refused) {
		t.Errorf("repointed pool member: got %q, want refusal", out)
	}
}

func TestHostsUpdateRejectsOtherClientsTunnel(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role, is_restricted) VALUES (2, 'scoped@b.c', 'x', 'admin', 1)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (2, 1)`,
		`UPDATE plans SET path_routing_enabled=1`,
		`INSERT INTO clients (id,user_id,display_name) VALUES (2,2,'other')`,
		`INSERT INTO customer_wg_peer (node_id, client_id, name, assigned_ip) VALUES (1, 2, 'other', '100.96.0.3')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for _, field := range []string{"backend_ip", "upstream_host[]", "loc_upstream_host[]"} {
		form := baseEditForm()
		form.Set(field, "100.96.0.3")
		switch field {
		case "upstream_host[]":
			form.Set("upstream_port[]", "10002")
			form.Set("upstream_enabled[]", "1")
		case "loc_upstream_host[]":
			form.Set("loc_path[]", "/app/*")
			form.Set("loc_action[]", "proxy")
			form.Set("loc_upstream_port[]", "10002")
		}
		if out := postHostEditScoped(t, db, form); !strings.Contains(out, "tunnel+address") {
			t.Errorf("%s: expected tunnel refusal, got %q", field, out)
		}
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM routes WHERE id = 7 AND backend_ip_override IS NULL").Scan(&n); err != nil || n != 1 {
		t.Fatalf("override changed, err=%v", err)
	}
}

func TestHostEditOperatorPeerAndContainer(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, q := range []string{
		`UPDATE users SET role='super_admin' WHERE id=1`,
		`INSERT INTO users (id,email,password_hash,role) VALUES (2,'peer@example.org','x','client')`,
		`INSERT INTO clients (id,user_id,display_name) VALUES (2,2,'other')`,
		`UPDATE caddy_nodes SET tunnel_enabled=1, tunnel_subnet='100.96.0.0/16'`,
		`INSERT INTO customer_wg_peer (id,node_id,client_id,name,assigned_ip,status)
		 VALUES (30,1,2,'other','100.96.0.3','active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	form := baseEditForm()
	form.Set("backend_ip", "100.96.0.3")
	if loc := postHostEdit(t, db, form); strings.Contains(loc, "err=") {
		t.Fatal(loc)
	}
	form.Set("via_wg_peer_id", "30")
	form.Set("backend_ip", "app.internal.invalid")
	form.Set("backend_resolve_node_side", "1")
	if loc := postHostEdit(t, db, form); strings.Contains(loc, "err=") {
		t.Fatal(loc)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM routes WHERE id=7 AND backend_resolve_node_side=1
	    AND via_wg_peer_id=30 AND dns_resolver_via_wg_peer_id=30 AND backend_ip_override='app.internal.invalid'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("container not bound to peer DNS: %d %v", n, err)
	}
}
