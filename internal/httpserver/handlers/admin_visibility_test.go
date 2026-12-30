package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/wgpeer"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func visibilityHandlers(t *testing.T, seed ...string) *AdminHandlers {
	t.Helper()
	db := mtlsTLSEditDB(t)
	for _, q := range append([]string{
		`INSERT INTO resellers (id, name, slug) VALUES (1, 'Partner', 'partner')`,
		`UPDATE clients SET reseller_id=1 WHERE id=1`,
		`INSERT INTO users (id, email, password_hash, role, is_restricted, reseller_id) VALUES
			(2, 'owner@example.test', 'x', 'super_admin', 0, NULL),
			(3, 'admin@example.test', 'x', 'admin', 0, NULL),
			(4, 'staff@example.test', 'x', 'admin', 1, NULL),
			(5, 'partner@example.test', 'x', 'reseller', 0, 1)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (4, 1)`,
	}, seed...) {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	h := editFormHandlers(t, db)
	h.AdminScope = adminscope.New(h.DB)
	return h
}

func visibilityRequest(handler http.HandlerFunc, uid int64, method, path, body string) *httptest.ResponseRecorder {
	role := map[int64]string{2: "super_admin", 3: "admin", 4: "admin", 5: "reseller"}[uid]
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sess := &auth.Session{UserID: uid, Role: role, Restricted: uid == 4}
	if uid == 5 {
		sess.ResellerID = 1
	}
	ctx := middleware.ContextWithSession(req.Context(), sess)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "7")
	rec := httptest.NewRecorder()
	handler(rec, req.WithContext(context.WithValue(ctx, chi.RouteCtxKey, rctx)))
	return rec
}

func TestAdminMapNodeVisibility(t *testing.T) {
	h := visibilityHandlers(t, `UPDATE caddy_nodes SET wg_ip='10.1.1.1', tunnel_enabled=1, tunnel_subnet='10.1.1.0/24',
		tunnel_endpoint='edge1.example:51820', fwd_mtu=1380 WHERE id=1`)
	ctx := context.Background()
	for _, ids := range [][]int64{nil, {1}} {
		c := h.loadAdminMapCounts(ctx, h.DB(), false, ids)
		if c.Nodes != 0 || c.HealthyNodes != 0 {
			t.Errorf("scoped counts: %+v", c)
		}
	}
	nodes := h.loadAdminMapNodes(ctx, h.DB(), false, []int64{1})
	if len(nodes) != 1 {
		t.Fatalf("got %d scoped nodes", len(nodes))
	}
	n := nodes[0]
	if n.WGIP != "" || n.TunnelSubnet != "" || n.TunnelEndpoint != "" || n.TunnelMTU.Valid || n.CurrentRoutes != 0 || n.MaxRoutes != 0 {
		t.Error("scoped node includes infrastructure details")
	}
	for _, uid := range []int64{2, 3, 4, 5} {
		page := visibilityRequest(h.AdminMap, uid, "GET", "/admin/map", "").Body.String()
		if !strings.Contains(page, "edge1.example") {
			t.Errorf("user %d missing visible node", uid)
		}
		for _, detail := range []string{"Fleet / tunnels", "route load", "10.1.1.1", "10.1.1.0/24", "MTU 1380"} {
			if strings.Contains(page, detail) != (uid <= 3) {
				t.Errorf("user %d: unexpected visibility of %q", uid, detail)
			}
		}
	}
}

func TestHostNodeErrorVisibility(t *testing.T) {
	t.Setenv("HPG_ADMIN_PROXY_PORTS", "2021")
	h := visibilityHandlers(t,
		`UPDATE routes SET last_compile_status='ok' WHERE id=7`,
		`UPDATE caddy_nodes SET api_url='http://node-detail.invalid:2019', allow_unauthenticated_admin=0,
			config_apply_error='node-detail.invalid' WHERE id=1`)
	for _, uid := range []int64{2, 3, 4, 5} {
		page := visibilityRequest(h.HostsList, uid, "GET", "/admin/hosts", "").Body.String()
		if !strings.Contains(page, "push failed") || strings.Contains(page, "node-detail.invalid") != (uid <= 3) {
			t.Errorf("user %d: wrong push details", uid)
		}
		rec := visibilityRequest(h.HostsPurgeCache, uid, "POST", "/admin/hosts/7/purge-cache", "")
		loc, err := rec.Result().Location()
		if err != nil {
			t.Fatal(err)
		}
		msg := loc.Query().Get("err")
		if !strings.HasPrefix(msg, "cache purge failed") || strings.Contains(msg, "node-detail.invalid") != (uid <= 3) {
			t.Errorf("user %d: purge message %q", uid, msg)
		}
	}
}

func TestLegacyRoutePushErrorVisibility(t *testing.T) {
	h := visibilityHandlers(t, `UPDATE routes SET status='failed', last_error='POST http://10.66.0.2:2019/load' WHERE id=7`)
	for _, uid := range []int64{2, 3, 4, 5} {
		page := visibilityRequest(h.HostsList, uid, "GET", "/admin/hosts", "").Body.String()
		if strings.Contains(page, "10.66.0.2") != (uid <= 3) || strings.Contains(page, routes.PushFailedMessage) != (uid > 3) {
			t.Errorf("user %d: unexpected route error visibility", uid)
		}
	}
	tpls, err := view.LoadAppTemplates()
	if err != nil {
		t.Fatal(err)
	}
	client := &ClientHandlers{DB: h.DB, Templates: tpls, Logger: h.Logger}
	for _, tc := range []struct{ status, message, want string }{
		{"failed", "POST http://10.66.0.2:2019/load", routes.PushFailedMessage},
		{"pending_dns", "DNS mismatch", "DNS mismatch"},
		{"pending_dns", "domain ownership not verified", "domain ownership not verified"},
	} {
		if _, err := h.DB().Exec("UPDATE routes SET status=?, last_error=? WHERE id=7", tc.status, tc.message); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/app/routes", nil)
		rec := httptest.NewRecorder()
		client.RoutesList(rec, req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 1, Role: "client"})))
		if page := rec.Body.String(); strings.Contains(page, "10.66.0.2") || !strings.Contains(page, tc.want) {
			t.Errorf("client route %q: expected %q without node details", tc.status, tc.want)
		}
	}
}

func TestTunnelNodePlacement(t *testing.T) {
	h := visibilityHandlers(t,
		`INSERT INTO users (id, email, password_hash, role) VALUES (6, 'other@example.test', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 6, 'other')`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (4, 2)`,
		`INSERT INTO reseller_plans (id, name) VALUES (5, 'pkg')`,
		`UPDATE resellers SET reseller_plan_id=5 WHERE id=1`,
		`INSERT INTO reseller_plan_node_groups (reseller_plan_id, node_group_id) VALUES (5, 1)`,
		`INSERT INTO node_groups (id, name, mode) VALUES (2, 'other', 'single')`,
		`UPDATE caddy_nodes SET tunnel_enabled=1 WHERE id=1`,
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, tunnel_enabled) VALUES
			(2, 'outside', 'http://127.0.0.1:2', 2, 1),
			(3, 'inside', 'http://127.0.0.1:3', 1, 1),
			(4, 'off', 'http://127.0.0.1:4', 1, 0)`)
	// No peer DB: an allowed request reaches the service without allocating keys.
	h.WGPeers = &wgpeer.Service{}
	for _, uid := range []int64{3, 4, 5} {
		page := visibilityRequest(h.TunnelsList, uid, "GET", "/admin/tunnels", "").Body.String()
		if !strings.Contains(page, `name="node_ids"`) || strings.Count(page, ">inside</option>") != 2 ||
			strings.Contains(page, ">outside</option>") != (uid == 3) || strings.Contains(page, ">off</option>") {
			t.Errorf("user %d: unexpected tunnel node options", uid)
		}
	}
	denied := wgpeer.ErrNodeUnavailable.Error()
	for _, tc := range []struct {
		uid        int64
		form, want string
	}{
		// Client 1 has an active service in group 1 only.
		{4, "node_id=1", "create failed: wgpeer: no db"},
		{4, "ha=1&node_ids=1&node_ids=3", "HA create failed: wgpeer: no db"},
		{4, "node_id=2", denied},
		{4, "node_id=1&node_id=3", denied},
		{4, "ha=1&node_ids=1&node_ids=3&node_ids=2", denied},
		{5, "node_id=2", denied},
		{5, "node_id=1&node_id=2", denied},
		{5, "node_id=99", denied},
		{5, "ha=1&node_ids=1&node_ids=3&node_ids=2", denied},
		{5, "ha=1&node_ids=4&node_ids=1", denied},
		{5, "ha=1&node_ids=1&node_ids=3&node_ids=bad", denied},
		{5, "node_id=1", "create failed: wgpeer: no db"},
		{5, "ha=1&node_ids=1&node_ids=3", "HA create failed: wgpeer: no db"},
		{3, "node_id=2", "create failed: wgpeer: no db"},
	} {
		rec := visibilityRequest(h.TunnelsCreate, tc.uid, "POST", "/admin/tunnels", "client_id=1&"+tc.form)
		loc, err := rec.Result().Location()
		if err != nil || rec.Code != http.StatusSeeOther || loc.Query().Get("err") != tc.want {
			t.Errorf("user %d, %s: got %d %v (%v), want %q", tc.uid, tc.form, rec.Code, loc, err, tc.want)
		}
	}

	// A node shown for client 1 must not be usable for another assigned client.
	rec := visibilityRequest(h.TunnelsCreate, 4, "POST", "/admin/tunnels", "client_id=2&node_id=1")
	loc, err := rec.Result().Location()
	if err != nil || rec.Code != http.StatusSeeOther || loc.Query().Get("err") != denied {
		t.Errorf("client without service: got %d %v (%v), want %q", rec.Code, loc, err, denied)
	}
}

func TestSettingsRequire2FARole(t *testing.T) {
	h := visibilityHandlers(t, "INSERT OR REPLACE INTO settings (`key`, value) VALUES ('security.require_admin_2fa', '1')")
	for _, tc := range []struct {
		uid  int64
		body string
		code int
		want string
	}{
		{3, "", http.StatusForbidden, "1"},
		{2, "require_admin_2fa=invalid", http.StatusBadRequest, "1"},
		{2, "", http.StatusSeeOther, "0"},
	} {
		rec := visibilityRequest(h.SettingsRequire2FA, tc.uid, "POST", "/admin/settings/require-2fa", tc.body)
		var got string
		err := h.DB().QueryRow("SELECT value FROM settings WHERE `key`='security.require_admin_2fa'").Scan(&got)
		if err != nil || rec.Code != tc.code || got != tc.want {
			t.Fatalf("user %d: status %d, setting %q, err %v", tc.uid, rec.Code, got, err)
		}
	}
}

func TestAdminSearchKeyOwnership(t *testing.T) {
	h := visibilityHandlers(t, `INSERT INTO api_keys (user_id, name, key_prefix, key_hash) VALUES
		(2, 'match-owner', 'abcdefgh', 'x'), (2, 'other', 'match123', 'y'), (3, 'match-mine', 'ijklmnop', 'z')`)
	for uid, want := range map[int64]int{2: 3, 3: 1, 4: 0, 5: 0} {
		rec := visibilityRequest(h.AdminSearch, uid, "GET", "/admin/search?q=match", "")
		var data struct{ Results []SearchResult }
		if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		if countKind(data.Results, "api_key") != want || (uid == 3 && !strings.Contains(rec.Body.String(), "match-mine")) {
			t.Errorf("user %d: got %+v", uid, data.Results)
		}
	}
}
