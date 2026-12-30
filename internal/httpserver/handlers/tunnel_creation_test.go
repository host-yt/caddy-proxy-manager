package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/wgpeer"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func tunnelPost(t *testing.T, handler http.HandlerFunc, path string, sess *auth.Session, form url.Values) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", "1")
	ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rc)
	rec := httptest.NewRecorder()
	handler(rec, req.WithContext(middleware.ContextWithSession(ctx, sess)))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("%s: status=%d body=%s", path, rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc.Query().Get("err")
}

func TestNodeTunnelEndpointValidation(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := limitedAdminHandlers(db)
	if _, err := db.Exec(`UPDATE caddy_nodes SET tunnel_pubkey='PUB', tunnel_endpoint='old.example:123',
		public_hostname=? WHERE id=1`, "bad\nhost"); err != nil {
		t.Fatal(err)
	}
	save := func(endpoint, want string, valid bool) {
		t.Helper()
		msg := tunnelPost(t, h.NodeTunnelEnable, "/admin/nodes/1/tunnel/enable", platformSess, url.Values{"endpoint": {endpoint}})
		var got string
		var enabled bool
		if err := db.QueryRow("SELECT tunnel_endpoint, tunnel_enabled FROM caddy_nodes WHERE id=1").Scan(&got, &enabled); err != nil {
			t.Fatal(err)
		}
		if (msg == "") != valid || got != want || enabled != valid {
			t.Errorf("endpoint %q: saved=%q enabled=%v message=%q", endpoint, got, enabled, msg)
		}
	}
	for _, bad := range []string{
		"", "a\nb:80", "a\rb:80", "a b:80", "host:0", "host:65536", "host:xyz",
		"a_\x00b", "a_\tb", "a_b:80\n", " a_b", `a_"b`, "a_'b", "host:_80",
	} {
		save(bad, "old.example:123", false)
	}
	save("edge.example", "edge.example:51821", true)
	save("edge_1.example", "edge_1.example:51821", true)
	save("192.0.2.1:51822", "192.0.2.1:51822", true)
	save("[2001:db8::1]:51821", "[2001:db8::1]:51821", true)
}

func TestNodeTunnelRotateLegacyUnderscoreEndpoint(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := limitedAdminHandlers(db)
	state, err := installstate.New(t.TempDir(), strings.Repeat("x", 32))
	if err != nil {
		t.Fatal(err)
	}
	h.State = state
	if _, err := db.Exec(`UPDATE caddy_nodes SET tunnel_pubkey='OLD', tunnel_endpoint='edge_1.example',
		tunnel_listen_port=51821 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	// Without Redis the handler warns after persisting the new keys.
	msg := tunnelPost(t, h.NodeTunnelRotate, "/admin/nodes/1/tunnel/rotate", platformSess, nil)
	if countRows(t, db, `SELECT COUNT(*) FROM caddy_nodes WHERE id=1 AND tunnel_pubkey<>'OLD'
		AND tunnel_endpoint='edge_1.example:51821'`) != 1 {
		t.Fatalf("node rotation failed: %s", msg)
	}
}

func TestTunnelDeleteResyncBeforeAddressReuse(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := pushQueueHandlers(db)
	h.WGPeers = pskTestHandler(db).Peers
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'b@example.test', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 2, 'b')`,
		`UPDATE caddy_nodes SET tunnel_enabled=1, tunnel_subnet='100.96.0.0/30', tunnel_next_octet=2 WHERE id=1`,
		`INSERT INTO customer_wg_peer (id, client_id, node_id, name, assigned_ip, status)
		 VALUES (7, 1, 1, 'old', '100.96.0.2', 'revoked')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	serveAsSuperAdmin(t, h.TunnelsDelete, httptest.NewRequest(http.MethodPost, "/admin/tunnels/7/delete", nil), "7")
	if countRows(t, db, "SELECT COUNT(*) FROM customer_wg_peer") != 0 ||
		countRows(t, db, "SELECT COUNT(*) FROM node_push_pending WHERE node_id=1 AND seq>pushed_seq") != 1 {
		t.Fatal("expected peer deletion and a pending push for node 1")
	}
	in := wgpeer.CreateInput{ClientID: 2, NodeID: 1}
	if _, _, err := h.WGPeers.Create(t.Context(), in); err == nil || !strings.Contains(err.Error(), "subnet exhausted") {
		t.Fatalf("only address must remain reserved before the push, got %v", err)
	}
	if _, err := db.Exec("UPDATE node_push_pending SET pushed_seq=seq WHERE node_id=1"); err != nil {
		t.Fatal(err)
	}
	peer, _, err := h.WGPeers.Create(t.Context(), in)
	if err != nil || peer.AssignedIP != "100.96.0.2" {
		t.Fatalf("after push: address=%q err=%v", peer.AssignedIP, err)
	}
}

func TestTunnelDeleteRollsBackWhenAddressHoldFails(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := pushQueueHandlers(db)
	if _, err := db.Exec(`INSERT INTO customer_wg_peer (id, client_id, node_id, name, assigned_ip, status)
		VALUES (1, 1, 1, 'old', '100.96.0.2', 'revoked')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER reject_hold BEFORE INSERT ON customer_wg_ip_hold
		BEGIN SELECT RAISE(ABORT, 'hold failed'); END`); err != nil {
		t.Fatal(err)
	}
	msg := tunnelPost(t, h.TunnelsDelete, "/admin/tunnels/1/delete", placementSuper, nil)
	if msg == "" || countRows(t, db, "SELECT COUNT(*) FROM customer_wg_peer WHERE id=1") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM node_push_pending") != 0 {
		t.Fatal("expected a failed deletion to preserve the peer and roll back the push")
	}
}

func TestClientDeleteResyncsCascadedPeers(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := pushQueueHandlers(db)
	for _, q := range []string{
		`PRAGMA foreign_keys=ON`,
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'b@example.test', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 2, 'b')`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id) VALUES (3, 'edge3', 'http://n3:2019', 1)`,
		`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip) VALUES
		 (2, 1, 'a', '100.96.0.2'), (2, 1, 'b', '100.96.0.3'), (2, 3, 'c', '100.96.0.2')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	serveAsSuperAdmin(t, h.ClientsDelete, httptest.NewRequest(http.MethodPost, "/admin/clients/2/delete", nil), "2")
	if countRows(t, db, "SELECT COUNT(*) FROM customer_wg_peer WHERE client_id=2") != 0 ||
		countRows(t, db, "SELECT COUNT(*) FROM node_push_pending WHERE node_id IN (1,3) AND seq>pushed_seq") != 2 ||
		countRows(t, db, "SELECT COUNT(*) FROM customer_wg_ip_hold") != 3 {
		t.Fatal("expected all three addresses held and both nodes queued after client deletion")
	}
}

func TestClientTunnelPlacementReturnsDBError(t *testing.T) {
	db := mtlsTLSEditDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := clientTunnelPlacement(t.Context(), 1)(tx, 1); !errors.Is(err, sql.ErrTxDone) {
		t.Fatalf("placement query returned %v, want sql.ErrTxDone", err)
	}
}

func TestSelfTunnelClientRollback(t *testing.T) {
	h, sess := packageHandlers(t)
	db := h.DB()
	h.WGPeers = pskTestHandler(db).Peers
	packageExec(t, db, "UPDATE reseller_plans SET max_clients=2 WHERE id=9")
	packageExec(t, db, `INSERT INTO caddy_nodes (id,name,api_url,node_group_id)
		VALUES (2,'edge2','http://n2:2019',1)`)
	packageExec(t, db, "UPDATE caddy_nodes SET tunnel_enabled=1, tunnel_subnet='100.96.0.0/24', tunnel_next_octet=2")
	one := url.Values{"client_id": {"self"}, "node_id": {"1"}}
	both := url.Values{"client_id": {"self"}, "ha": {"1"}, "node_ids": {"1", "2"}}
	post := func(form url.Values, want string) {
		t.Helper()
		msg := tunnelPost(t, h.TunnelsCreate, "/admin/tunnels", sess, form)
		if (want == "" && msg != "") || !strings.Contains(msg, want) {
			t.Fatalf("form %v: got %q, want %q", form, msg, want)
		}
	}
	assertEmpty := func() {
		t.Helper()
		for _, query := range []string{
			"SELECT COUNT(*) FROM clients WHERE user_id=2",
			"SELECT COUNT(*) FROM customer_wg_peer",
			"SELECT COUNT(*) FROM customer_wg_bootstrap",
			"SELECT COUNT(*) FROM caddy_nodes WHERE tunnel_next_octet<>2",
		} {
			if n := countRows(t, db, query); n != 0 {
				t.Fatalf("after failed self-tunnel: %s returned %d", query, n)
			}
		}
	}
	post(url.Values{"client_id": {"self"}, "node_id": {"99"}}, "node not available")
	assertEmpty()

	// Fail after peer insertion, including after both HA addresses are reserved.
	packageExec(t, db, `CREATE TRIGGER fail_bootstrap BEFORE INSERT ON customer_wg_bootstrap
		BEGIN SELECT RAISE(ABORT, 'bootstrap refused'); END`)
	for _, form := range []url.Values{one, both} {
		post(form, "bootstrap refused")
		assertEmpty()
	}
	packageExec(t, db, "DROP TRIGGER fail_bootstrap")
	packageExec(t, db, "UPDATE reseller_plans SET max_clients=1 WHERE id=9")
	post(one, "client limit reached")
	assertEmpty()

	// The retry takes the last slot. Further tunnels reuse that same client.
	packageExec(t, db, "UPDATE reseller_plans SET max_clients=2 WHERE id=9")
	post(both, "")
	post(one, "")
	if n := countRows(t, db, "SELECT COUNT(*) FROM clients WHERE user_id=2 AND reseller_id=7"); n != 1 {
		t.Fatalf("self-clients after retry: %d", n)
	}
	if n := countRows(t, db, `SELECT COUNT(*) FROM customer_wg_peer p
		JOIN clients c ON c.id=p.client_id WHERE c.user_id=2 AND c.reseller_id=7`); n != 3 {
		t.Fatalf("self-peers after retry: %d", n)
	}
	if n := countRows(t, db, "SELECT COUNT(*) FROM customer_wg_bootstrap"); n != 2 {
		t.Fatalf("bootstrap tokens after retry: %d", n)
	}

	// A released self-client must not be reclaimed by another request.
	packageExec(t, db, "UPDATE clients SET reseller_id=NULL WHERE user_id=2")
	post(one, errSelfClientOutOfScope.Error())
	if countRows(t, db, "SELECT COUNT(*) FROM customer_wg_peer") != 3 {
		t.Fatal("created a peer on a released self-client")
	}
}

func TestPlatformSelfTunnelAllocationFailure(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := limitedAdminHandlers(db)
	h.WGPeers = pskTestHandler(db).Peers
	packageExec(t, db, "INSERT INTO users (id,email,password_hash,role) VALUES (3,'admin@example.org','x','admin')")
	packageExec(t, db, "UPDATE caddy_nodes SET tunnel_enabled=1, tunnel_subnet='100.96.0.0/31'")
	form := url.Values{"client_id": {"self"}, "node_id": {"1"}}
	if msg := tunnelPost(t, h.TunnelsCreate, "/admin/tunnels", platformSess, form); !strings.Contains(msg, "subnet exhausted") {
		t.Fatalf("expected allocation failure, got %q", msg)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM clients WHERE user_id=3") != 0 {
		t.Fatal("platform self-client survived failed allocation")
	}
}

func TestAdminTunnelPlacement(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := limitedAdminHandlers(db)
	h.WGPeers = pskTestHandler(db).Peers
	var err error
	h.Templates, err = view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO reseller_plans (id, name) VALUES (5, 'basic')`,
		`INSERT INTO resellers (id, name, slug, reseller_plan_id) VALUES (7, 'reseller', 'reseller', 5)`,
		`INSERT INTO reseller_plan_node_groups (reseller_plan_id, node_group_id) VALUES (5, 1)`,
		`UPDATE clients SET reseller_id=7 WHERE id=1`,
		`INSERT INTO users (id, email, password_hash, role, reseller_id, is_restricted) VALUES
		 (2, 'r@example.test', 'x', 'admin', 7, 1), (3, 'a@example.test', 'x', 'admin', NULL, 1)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (3, 1)`,
		`INSERT INTO node_groups (id, name) VALUES (2, 'other')`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id) VALUES (2, 'edge2', 'http://n2:2019', 2)`,
		`UPDATE caddy_nodes SET tunnel_enabled=1, tunnel_subnet='100.96.0.0/24'`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed %s: %v", q, err)
		}
	}
	restricted := &auth.Session{UserID: 3, Role: "admin", Restricted: true}
	for _, sess := range []*auth.Session{resellerSess, restricted} {
		req := httptest.NewRequest(http.MethodGet, "/admin/tunnels", nil)
		rec := httptest.NewRecorder()
		h.TunnelsList(rec, req.WithContext(middleware.ContextWithSession(req.Context(), sess)))
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, ">edge1</option>") || strings.Contains(body, "edge2") {
			t.Fatalf("unexpected picker for user %d (status %d)", sess.UserID, rec.Code)
		}
	}
	one := url.Values{"client_id": {"1"}, "node_id": {"1"}}
	two := url.Values{"client_id": {"1"}, "node_id": {"2"}}
	both := url.Values{"client_id": {"1"}, "ha": {"1"}, "node_ids": {"1", "2"}}
	for _, sess := range []*auth.Session{resellerSess, restricted} {
		for _, form := range []url.Values{two, both} {
			if msg := tunnelPost(t, h.TunnelsCreate, "/admin/tunnels", sess, form); !strings.Contains(msg, "node not available") {
				t.Fatalf("user %d, form %v: %q", sess.UserID, form, msg)
			}
		}
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM customer_wg_peer").Scan(&count); err != nil || count != 0 {
		t.Fatalf("peers after refusal=%d err=%v", count, err)
	}
	if msg := tunnelPost(t, h.TunnelsCreate, "/admin/tunnels", restricted, one); msg != "" {
		t.Fatalf("active service: %s", msg)
	}
	if _, err := db.Exec("UPDATE services SET status='suspended' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if msg := tunnelPost(t, h.TunnelsCreate, "/admin/tunnels", restricted, one); !strings.Contains(msg, "node not available") {
		t.Fatalf("suspended service: %q", msg)
	}
	if msg := tunnelPost(t, h.TunnelsCreate, "/admin/tunnels", resellerSess, one); msg != "" {
		t.Fatalf("package grant: %s", msg)
	}
	if msg := tunnelPost(t, h.TunnelsCreate, "/admin/tunnels", placementSuper, both); msg != "" {
		t.Fatalf("platform HA: %s", msg)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM customer_wg_peer").Scan(&count); err != nil || count != 4 {
		t.Fatalf("peers after allowed requests=%d err=%v", count, err)
	}
	if _, err := db.Exec("UPDATE customer_wg_peer SET status='revoked' WHERE peer_group_id IS NULL"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/admin/tunnels", nil)
	rec := httptest.NewRecorder()
	h.TunnelsList(rec, req.WithContext(middleware.ContextWithSession(req.Context(), placementSuper)))
	body := rec.Body.String()
	if strings.Count(body, "Client usage 3 / 256") != 3 || strings.Count(body, "Client usage 1 / 256") != 1 {
		t.Fatal("expected per-node counts including revoked peers and the default limit")
	}
}

func TestClientTunnelLimitWithoutRedis(t *testing.T) {
	db := mtlsTLSEditDB(t)
	admin := limitedAdminHandlers(db)
	if _, err := db.Exec(`UPDATE caddy_nodes SET tunnel_enabled=1, tunnel_subnet='100.96.0.0/24'`); err != nil {
		t.Fatal(err)
	}
	save := func(limit string) string {
		return tunnelPost(t, admin.SettingsWireguard, "/admin/settings/wireguard", placementSuper, url.Values{"tunnel_limit": {limit}})
	}
	if msg := save("1"); msg != "" {
		t.Fatal(msg)
	}
	if msg := save("-1"); msg == "" {
		t.Fatal("negative limit accepted")
	}
	h := &ClientHandlers{DB: admin.DB, Logger: admin.Logger, WGPeers: pskTestHandler(db).Peers}
	create := func() string {
		return tunnelPost(t, h.ClientTunnelsCreate, "/app/tunnels", &auth.Session{UserID: 1, Role: "client"}, url.Values{"node_id": {"1"}})
	}
	if msg := create(); msg != "" {
		t.Fatal(msg)
	}
	if msg := create(); !strings.Contains(msg, wgpeer.ErrTunnelLimit.Error()) {
		t.Fatalf("expected limit message, got %q", msg)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM customer_wg_peer").Scan(&count); err != nil || count != 1 {
		t.Fatalf("peers=%d err=%v", count, err)
	}
	if msg := save("0"); msg != "" {
		t.Fatal(msg)
	}
	if msg := create(); msg != "" {
		t.Fatalf("zero limit: %s", msg)
	}
}

func TestClientTunnelCreateRateLimit(t *testing.T) {
	rdb := portalTestRedis(t)
	db := mtlsTLSEditDB(t)
	admin := limitedAdminHandlers(db)
	h := &ClientHandlers{DB: admin.DB, Logger: admin.Logger, WGPeers: pskTestHandler(db).Peers, ReissueRDB: rdb}
	id := time.Now().UnixNano()
	if _, err := db.Exec("INSERT INTO users (id, email, password_hash, role) VALUES (2, 'b@example.test', 'x', 'client')"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO clients (id, user_id, display_name) VALUES (?, 2, 'b')", id); err != nil {
		t.Fatal(err)
	}
	key := "hpg:ctun:create:" + itoa64(id)
	if err := rdb.Set(t.Context(), key, 5, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	defer rdb.Del(context.Background(), key)
	msg := tunnelPost(t, h.ClientTunnelsCreate, "/app/tunnels", &auth.Session{UserID: 2, Role: "client"}, url.Values{"node_id": {"1"}})
	if !strings.Contains(msg, "too many requests") {
		t.Fatalf("sixth attempt: %q", msg)
	}
}
