package handlers

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	_ "modernc.org/sqlite"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/quota"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func TestEnsureAdminServicePicksPortRange(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		"CREATE TABLE plans (id INTEGER PRIMARY KEY, reseller_id INTEGER)",
		"INSERT INTO plans VALUES (1,NULL),(2,NULL)",
		`CREATE TABLE services (id INTEGER PRIMARY KEY AUTOINCREMENT, client_id INT, name TEXT, backend_ip TEXT,
		   allowed_port_start INT, allowed_port_end INT, plan_id INT, node_group_id INT, status TEXT)`,
		`INSERT INTO services (client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id, status) VALUES
		   (1,'a','10.0.0.1',80,80,1,1,'active'), (1,'b','10.0.0.1',5000,5000,1,1,'active')`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, user_id INTEGER, reseller_id INTEGER)`,
		`INSERT INTO clients (id, reseller_id) VALUES (1, NULL)`,
		`CREATE TABLE caddy_nodes (id INTEGER PRIMARY KEY, node_group_id INTEGER, tunnel_subnet TEXT, tunnel_enabled INTEGER DEFAULT 0)`,
		`CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT, reseller_id INTEGER, is_restricted INTEGER)`,
		`CREATE TABLE customer_wg_peer (node_id INTEGER, client_id INTEGER, assigned_ip TEXT)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(tx)
	for _, c := range []struct {
		port int
		want int64
	}{{80, 1}, {5000, 2}, {0, 1}, {8080, 3}} { // 8080 matches nothing: new service
		got, err := ensureAdminService(ctx, tx, nil, 1, "10.0.0.1", c.port, 1, 1)
		if err != nil || got != c.want {
			t.Fatalf("port %d: got %d err %v, want %d", c.port, got, err, c.want)
		}
	}
	// Same backend and port in another node group: never reuse the group-1
	// service, or the route would land on group-1 nodes.
	got, err := ensureAdminService(ctx, tx, nil, 1, "10.0.0.1", 80, 2, 2)
	if err != nil || got != 4 {
		t.Fatalf("group 2: got %d err %v, want a new service 4", got, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var group int64
	if err := db.QueryRow("SELECT node_group_id FROM services WHERE id = ?", got).Scan(&group); err != nil || group != 2 {
		t.Fatalf("new service group = %d (err %v), want 2", group, err)
	}
}

// Self-provisioning a new backend creates a service; for a reseller-owned
// self-client it must respect the reseller's service cap like any other create.
func TestEnsureAdminServiceEnforcesResellerServiceCap(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`CREATE TABLE services (id INTEGER PRIMARY KEY AUTOINCREMENT, client_id INT, name TEXT, backend_ip TEXT,
		   allowed_port_start INT, allowed_port_end INT, plan_id INT, node_group_id INT, status TEXT)`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, user_id INTEGER, reseller_id INTEGER)`,
		`CREATE TABLE resellers (id INTEGER PRIMARY KEY, reseller_plan_id INTEGER, overselling_allowed INTEGER)`,
		`CREATE TABLE reseller_plans (id INTEGER PRIMARY KEY, max_clients INT, max_services_total INT, max_domains_total INT)`,
		`CREATE TABLE plans (id INTEGER PRIMARY KEY, max_domains INT, kind TEXT, reseller_id INTEGER)`,
		`INSERT INTO clients (id, reseller_id) VALUES (2, 7)`,
		`CREATE TABLE caddy_nodes (id INTEGER PRIMARY KEY, node_group_id INTEGER, tunnel_subnet TEXT, tunnel_enabled INTEGER DEFAULT 0)`,
		`CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT, reseller_id INTEGER, is_restricted INTEGER)`,
		`CREATE TABLE customer_wg_peer (node_id INTEGER, client_id INTEGER, assigned_ip TEXT)`,
		`INSERT INTO caddy_nodes (id, node_group_id) VALUES (1, 1)`,
		`INSERT INTO customer_wg_peer VALUES (1, 1, '100.96.0.7')`,
		`INSERT INTO resellers (id, reseller_plan_id, overselling_allowed) VALUES (7, 1, 0)`,
		`INSERT INTO reseller_plans (id, max_clients, max_services_total, max_domains_total) VALUES (1, 0, 1, 0)`,
		`INSERT INTO plans (id, max_domains, kind) VALUES (1, 1000000, 'npm')`,
		`INSERT INTO services (client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id, status)
		   VALUES (2, 'a', '10.0.0.1', 1, 65535, 1, 1, 'active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	q := &quota.Service{DB: func() *sql.DB { return db }}
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(tx)
	if id, err := ensureAdminService(ctx, tx, q, 2, "10.0.0.1", 80, 1, 1); err != nil || id != 1 {
		t.Fatalf("existing service reuse: id=%d err=%v", id, err)
	}
	if _, err := ensureAdminService(ctx, tx, q, 2, "100.96.0.7", 80, 1, 1); !errors.Is(err, routes.ErrForeignTunnel) {
		t.Fatalf("foreign backend must be refused before quota: %v", err)
	}
	if _, err := ensureAdminService(ctx, tx, q, 2, "10.0.0.2", 80, 1, 1); !errors.Is(err, quota.ErrServiceQuota) {
		t.Fatalf("new backend over the service cap: err=%v, want ErrServiceQuota", err)
	}
	if _, err := tx.Exec("UPDATE services SET backend_ip='100.96.0.7' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureAdminService(ctx, tx, q, 2, "100.96.0.7", 80, 1, 1); !errors.Is(err, routes.ErrForeignTunnel) {
		t.Fatalf("reused service escaped ownership check: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM services").Scan(&n)
	if n != 1 {
		t.Fatalf("services = %d, want 1 (rejected insert must not commit)", n)
	}
}

func hostTunnelPlacementDB(t *testing.T) *sql.DB {
	t.Helper()
	db := mtlsTLSEditDB(t)
	seedTunnelPlacement(t, db)
	return db
}

func seedTunnelPlacement(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (4, 'b@b.c', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 4, 'other')`,
		`UPDATE node_groups SET mode = 'active_active' WHERE id = 1`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, max_routes, is_enabled, approved_at)
		   VALUES (2, 'edge2', 'http://127.0.0.1:2', 1, 10, 1, CURRENT_TIMESTAMP)`,
		`INSERT INTO customer_wg_peer (id, client_id, node_id, peer_group_id, name, assigned_ip, status) VALUES
		   (1, 1, 1, 'ha', 'primary', '100.96.0.4', 'active'),
		   (2, 1, 2, 'ha', 'secondary', '100.96.0.5', 'active'),
		   (3, 2, 2, 'ha', 'foreign', '100.96.0.4', 'active'),
		   (4, 2, 1, NULL, 'other', '100.96.0.7', 'active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHostsUpdateChecksTunnelOwnershipBeforeWriting(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	seedTunnelPlacement(t, db)
	post := func(form url.Values) string {
		return packagePost(h.HostsUpdate, sess, "7", form).Header().Get("Location")
	}
	if _, err := db.Exec("INSERT INTO route_node_assignments (route_id, node_id) VALUES (7, 2)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET backend_ip_override = '10.0.0.8' WHERE id = 7"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE services SET backend_ip = '100.96.0.7' WHERE id = 1"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		fields map[string]string
	}{
		{"primary", map[string]string{"backend_ip": "100.96.0.7"}},
		{"fan-out", map[string]string{"backend_ip": "100.96.0.4"}},
		{"service fallback", map[string]string{"backend_ip": ""}},
		{"independent override", map[string]string{"via_wg_peer_id": "1", "backend_ip": "100.96.0.7"}},
		{"pool", map[string]string{"upstream_host[]": "100.96.0.4", "upstream_port[]": "10001"}},
		{"location", map[string]string{"loc_path[]": "/private", "loc_upstream_host[]": "100.96.0.7", "loc_upstream_port[]": "10001"}},
		{"SSO", map[string]string{"sso_provider_url": "https://100.96.0.4"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := baseEditForm()
			for key, value := range tc.fields {
				form.Set(key, value)
			}
			loc := post(form)
			if !strings.Contains(loc, url.QueryEscape(routes.ErrForeignTunnel.Error())) {
				t.Fatalf("expected tunnel refusal, got %s", loc)
			}
			var stored string
			if err := db.QueryRow("SELECT backend_ip_override FROM routes WHERE id = 7").Scan(&stored); err != nil || stored != "10.0.0.8" {
				t.Fatalf("rejected edit changed the override: %q, err=%v", stored, err)
			}
		})
	}
	// With the peer selected, its address on node 1 denotes the local member
	// on node 2, even though a different client owns that literal there.
	form := baseEditForm()
	form.Set("backend_ip", "100.96.0.4")
	form.Set("via_wg_peer_id", "1")
	if loc := post(form); loc == "" || strings.Contains(loc, "err=") {
		t.Fatalf("valid local members rejected: %s", loc)
	}
	var peerID int64
	if err := db.QueryRow("SELECT via_wg_peer_id FROM routes WHERE id = 7 AND backend_ip_override IS NULL").Scan(&peerID); err != nil || peerID != 1 {
		t.Fatalf("peer not saved: %d, err=%v", peerID, err)
	}
	form.Set("backend_ip", "100.96.0.5")
	form.Set("via_wg_peer_id", "2")
	if loc := post(form); loc == "" || strings.Contains(loc, "err=") {
		t.Fatalf("HA member on the secondary rejected: %s", loc)
	}
	form.Set("via_wg_peer_id", "1")
	form.Set("backend_ip", "100.96.0.4")
	if _, err := db.Exec("UPDATE customer_wg_peer SET status = 'revoked' WHERE id = 2"); err != nil {
		t.Fatal(err)
	}
	if loc := post(form); !strings.Contains(loc, url.QueryEscape(routes.ErrTunnelNotOnNode.Error())) {
		t.Fatalf("missing fan-out member accepted: %s", loc)
	}
}

func TestHostsCreateChecksLocalHATunnelMembers(t *testing.T) {
	db := hostTunnelPlacementDB(t)
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(tx)
	for _, tc := range []struct {
		peer int64
		host string
		want error
	}{
		{0, "100.96.0.7", routes.ErrForeignTunnel}, // no candidate owns it
		{3, "100.96.0.4", routes.ErrTunnelNotOnNode},
		{1, "100.96.0.7", routes.ErrForeignTunnel}, // independent override
	} {
		if _, err := ensureAdminServiceWithResolution(ctx, tx, nil, 1, tc.host, 80, 1, 1, tc.peer, false); !errors.Is(err, tc.want) {
			t.Fatalf("peer %d host %s: got %v, want %v", tc.peer, tc.host, err, tc.want)
		}
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	// The service has an eligible candidate, but the unbound literal
	// cannot serve every copy. The whole provision must roll back.
	svc := &routes.Service{DB: db, Logger: slog.Default()}
	admin := &AdminHandlers{Routes: svc, Logger: svc.Logger}
	_, err = svc.CreateWithService(ctx, routes.CreateInput{Domain: "unbound.example", UpstreamPort: 80, Disabled: true},
		admin.adminServiceProvisioner(ctx, &auth.Session{UserID: 1}, "100.96.0.4", 80, 1, 1))
	if !errors.Is(err, routes.ErrForeignTunnel) || countRows(t, db, "SELECT COUNT(*) FROM services") != 1 {
		t.Fatalf("unbound fan-out: %v", err)
	}

	// With no explicit backend the form keys the service on peer 1's address.
	// Only the primary uses that address. Node 2 dials its own member.
	tpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	bg, cancel := context.WithCancel(ctx)
	cancel()
	h := &AdminHandlers{
		DB:        func() *sql.DB { return db },
		Logger:    slog.Default(),
		Templates: tpls,
		Routes:    &routes.Service{DB: db, Logger: slog.Default(), BgCtx: bg},
	}
	form := url.Values{
		"domain": {"ha.example"}, "port": {"80"}, "node_group_id": {"1"}, "via_wg_peer_id": {"1"},
	}
	req := httptest.NewRequest(http.MethodPost, "/admin/hosts", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.HostsCreate(rec, req.WithContext(middleware.ContextWithSession(ctx, &auth.Session{UserID: 1, Role: "super_admin"})))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("create returned %d: %s", rec.Code, rec.Body.String())
	}
	var serviceID int64
	if err := db.QueryRow(`SELECT s.id FROM services s JOIN routes r ON r.service_id = s.id
		JOIN route_node_assignments a ON a.route_id = r.id AND a.node_id = 2
		WHERE r.domain = 'ha.example' AND r.domain_verified = 1 AND s.backend_ip = '100.96.0.4'
		  AND r.via_wg_peer_id = 1 AND r.backend_ip_override IS NULL`).Scan(&serviceID); err != nil {
		t.Fatalf("missing HA route with local peer selection: %v", err)
	}

	// Reusing the service must still revalidate the fan-out member. A
	// conflicting local allocation counts even while held after revocation.
	in := routes.CreateInput{
		ServiceID: serviceID, Domain: "again.example", UpstreamPort: 81, ViaWGPeerID: 1, Disabled: true,
	}
	if _, err := db.Exec(`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip, status)
		VALUES (2, 2, 'held', '::ffff:100.96.0.5', 'revoked')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Routes.Create(ctx, 0, in); !errors.Is(err, routes.ErrForeignTunnel) {
		t.Fatalf("conflicting local member: %v", err)
	}
	// The foreign peer with the same group ID cannot replace a revoked member.
	if _, err := db.Exec("UPDATE customer_wg_peer SET status = 'revoked' WHERE id = 2"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Routes.Create(ctx, 0, in); !errors.Is(err, routes.ErrTunnelNotOnNode) {
		t.Fatalf("missing local member: %v", err)
	}
}

func TestHostsCreateRollsBackServiceWhenTunnelPlacementChanges(t *testing.T) {
	db := hostTunnelPlacementDB(t)
	ctx := t.Context()
	h := &AdminHandlers{Logger: slog.Default(), Routes: &routes.Service{DB: db, Logger: slog.Default()}}
	provision := h.adminServiceProvisionerWithResolution(ctx, &auth.Session{UserID: 1}, "::ffff:100.96.0.4", 80, 1, 1, 1, false)
	in := routes.CreateInput{Domain: "changed.example", UpstreamPort: 80, ViaWGPeerID: 1, Disabled: true}
	_, err := h.Routes.CreateWithService(ctx, in, func(tx *sql.Tx) (int64, int64, error) {
		clientID, id, err := provision(tx)
		if err != nil {
			return 0, 0, err
		}
		// The secondary loses its local member after the initial backend check.
		_, err = tx.ExecContext(ctx, "UPDATE customer_wg_peer SET status='revoked' WHERE id=2")
		return clientID, id, err
	})
	if !errors.Is(err, routes.ErrTunnelNotOnNode) {
		t.Fatalf("missing secondary member: %v", err)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM services").Scan(&count); err != nil || count != 1 {
		t.Fatalf("services after failed placement=%d err=%v, want only the original service", count, err)
	}
}

func TestServiceWritesCheckTunnelOwner(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'b@b.c', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 2, 'other')`,
		`INSERT INTO node_groups (id, name) VALUES (2, 'other')`,
		`INSERT INTO plans (id, name, node_group_id) VALUES (2, 'other', 2)`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id) VALUES (2, 'edge2', 'http://127.0.0.1:2', 2)`,
		`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip, status) VALUES
		   (2, 1, 'placed', '100.96.0.7', 'active'), (2, 2, 'prospective', '100.96.0.8', 'active'),
		   (1, 2, 'candidate', '100.96.0.7', 'active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	getDB := func() *sql.DB { return db }
	admin := &AdminHandlers{DB: getDB, Logger: slog.Default(), Routes: &routes.Service{DB: db}}
	post := func(handler http.HandlerFunc, client, backend string) url.Values {
		t.Helper()
		form := url.Values{
			"name": {"edited"}, "client_id": {client}, "plan_id": {"2"},
			"backend_ip": {backend}, "port_start": {"10000"}, "port_end": {"20000"},
		}
		req := httptest.NewRequest(http.MethodPost, "/admin/services", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", "1")
		ctx := middleware.ContextWithSession(withChi(req.Context(), rctx), &auth.Session{UserID: 1, Role: "super_admin"})
		rec := httptest.NewRecorder()
		handler(rec, req.WithContext(ctx))
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil || rec.Code != http.StatusSeeOther {
			t.Fatalf("response %d, location %v: %v", rec.Code, loc, err)
		}
		return loc.Query()
	}
	if got := post(admin.ServicesCreate, "1", "100.96.0.8"); !strings.Contains(got.Get("err"), routes.ErrForeignTunnel.Error()) {
		t.Errorf("panel create: %v", got)
	}
	// Client 1 owns .7 in the new group, but route 7 still inherits it on node 1.
	for _, backend := range []string{"::ffff:100.96.0.7", "100.96.0.8"} {
		if got := post(admin.ServicesUpdate, "1", backend); !strings.Contains(got.Get("err"), routes.ErrForeignTunnel.Error()) {
			t.Errorf("panel update %s: %v", backend, got)
		}
	}
	api := &APIHandlers{DB: getDB, Logger: slog.Default()}
	fb := &FOSSBillingHandlers{DB: getDB}
	for path, handler := range map[string]http.HandlerFunc{
		"/api/v1/services":             api.ServiceCreate,
		"/api/v1/provisioning/service": fb.ProvisionService,
	} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(
			`{"client_id":1,"name":"new","backend_ip":"100.96.0.8","plan_id":2,
			  "port_start":10000,"port_end":20000,"allowed_port_start":10000,"allowed_port_end":20000,"external_ref":"order"}`))
		ctx := middleware.ContextWithAPICaller(req.Context(), &middleware.APICaller{UserID: 1, Role: "super_admin"})
		rec := httptest.NewRecorder()
		handler(rec, req.WithContext(ctx))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "backend_ip not allowed") {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM services WHERE backend_ip <> '10.9.9.9'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("unexpected service writes: %d, err=%v", n, err)
	}
	if got := post(admin.ServicesUpdate, "2", "100.96.0.8"); got.Get("flash") != "Service updated" {
		t.Errorf("new owner can use their own peer: %v", got)
	}
}

func TestEnsureAdminServiceReusesWinnerAtClientLock(t *testing.T) {
	h, _ := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "UPDATE reseller_plans SET max_services_total=2 WHERE id=9")
	// Make the competing insert visible exactly as this request obtains
	// the client lock. The winner consumed the last subscription slot.
	setMTLSSQLHook(t, func(exec func(string) error, query string) error {
		if strings.Contains(query, "SELECT c.reseller_id, p.reseller_id FROM clients") {
			return exec(`INSERT INTO services (id,client_id,name,backend_ip,allowed_port_start,allowed_port_end,plan_id,node_group_id)
				VALUES (2,1,'winner','10.0.0.2',1,65535,1,1)`)
		}
		return nil
	})
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTx(tx)
	id, err := ensureAdminService(context.Background(), tx, &quota.Service{}, 1, "10.0.0.2", 80, 1, 1)
	if err != nil || id != 2 {
		t.Fatalf("expected to reuse the winner, got id=%d err=%v", id, err)
	}
	var n, winners int
	if err := tx.QueryRow("SELECT COUNT(*), SUM(name='winner') FROM services").Scan(&n, &winners); err != nil || n != 2 || winners != 1 {
		t.Fatalf("services=%d winners=%d err=%v, want 2 services including the winner", n, winners, err)
	}
}

func TestHostEditRejectsChangedServiceBackend(t *testing.T) {
	db := mtlsTLSEditDB(t)
	changed := false
	setMTLSSQLHook(t, func(exec func(string) error, q string) error {
		if !changed && strings.Contains(q, "SELECT client_id, backend_ip FROM services WHERE id = ?") {
			changed = true
			return exec("UPDATE services SET backend_ip='10.1.1.1' WHERE id=1")
		}
		return nil
	})
	form := baseEditForm()
	form.Set("backend_ip", "")
	if loc := postHostEdit(t, db, form); !changed || !strings.Contains(loc, "service+changed") {
		t.Fatalf("stale fallback accepted: %s", loc)
	}
}
