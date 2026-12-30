package handlers

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	_ "github.com/go-sql-driver/mysql"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

// insertUnprobedNode creates a caddy_node that was never declared/probed
// (modules_probed_at NULL, all has_* = 0) and returns its id + cleanup.
func insertUnprobedNode(t *testing.T, db *sql.DB) (int64, func()) {
	t.Helper()
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, "SET FOREIGN_KEY_CHECKS=0"); err != nil {
		t.Fatalf("disable FK checks: %v", err)
	}
	name := fmt.Sprintf("capregress_%d", time.Now().UnixNano())
	res, err := db.ExecContext(ctx,
		`INSERT INTO caddy_nodes (name, api_url, node_group_id, max_routes, is_enabled,
		    has_waf, has_l4, has_dns_module, has_rate_limit, has_geoip, modules_probed_at, approved_at)
		 VALUES (?, 'http://10.9.9.9:2019', 9999, 100, 1, 0, 0, 0, 0, 0, NULL, NOW())`, name)
	if err != nil {
		t.Fatalf("insert node: %v", err)
	}
	id, _ := res.LastInsertId()
	cleanup := func() { _, _ = db.ExecContext(ctx, "DELETE FROM caddy_nodes WHERE id = ?", id) }
	return id, cleanup
}

func TestNodeEditSavePreservesEnvBackedWAF(t *testing.T) {
	db := openTestDBHandlers(t)
	defer db.Close()
	nodeID, cleanup := insertUnprobedNode(t, db)
	defer cleanup()
	id := fmt.Sprint(nodeID)
	h := editFormHandlers(t, db)
	h.Routes.WAFModuleAvailable = true
	h.Routes.RateLimitModuleAvailable = true
	sess := &auth.Session{UserID: 1, Role: "super_admin"}
	checkForm := func(declared bool) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/admin/nodes/"+id+"/edit", nil)
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", id)
		rec := httptest.NewRecorder()
		h.NodesEdit(rec, req.WithContext(middleware.ContextWithSession(withChi(req.Context(), rc), sess)))
		if !strings.Contains(rec.Body.String(), `type="hidden" name="modules_form_version" value="1"`) {
			t.Fatal("node edit form missing module version marker")
		}
		for name, want := range map[string]bool{"has_waf": true, "has_rate_limit": declared, "declare_modules": declared} {
			_, rest, found := strings.Cut(rec.Body.String(), `name="`+name+`"`)
			tag, _, _ := strings.Cut(rest, ">")
			if !found || strings.Contains(tag, "checked") != want {
				t.Fatalf("%s checked=%v expected, found=%v tag=%s", name, want, found, tag)
			}
		}
	}
	checkForm(false)
	form := url.Values{"modules_form_version": {"1"}, "has_waf": {"1"}, "outbound_ips": {"203.0.113.7"}}
	for _, declare := range []bool{false, true, false} {
		if declare {
			form.Set("declare_modules", "1")
			form.Set("has_rate_limit", "1")
		} else {
			form.Del("declare_modules")
		}
		rec := packagePost(h.NodesUpdate, sess, id, form)
		var probed, rate, waf bool
		err := db.QueryRow(`SELECT modules_probed_at IS NOT NULL, has_rate_limit,
			CASE WHEN modules_probed_at IS NULL THEN 1 ELSE has_waf END
			FROM caddy_nodes WHERE id=? AND outbound_ips IS NOT NULL`, nodeID).Scan(&probed, &rate, &waf)
		if err != nil || probed != declare || rate != declare || !waf || rec.Code != http.StatusSeeOther {
			t.Fatalf("declared=%v probed=%v rate=%v waf=%v err=%v", declare, probed, rate, waf, err)
		}
		checkForm(declare)
	}
}

func TestLegacyNodeEditPreservesModuleDeclaration(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)
	sess := &auth.Session{UserID: 1, Role: "super_admin"}
	packageExec(t, db, `UPDATE caddy_nodes SET modules_probed_at='2020-01-01 00:00:00',
		has_waf=0, has_l4=1, has_dns_module=1, has_rate_limit=1, has_geoip=0 WHERE id=1`)
	// The old page predates both the override control and the L4 declaration.
	form := url.Values{"has_waf": {"1"}, "has_geoip": {"1"}, "caddy_version": {"2.11.4"}}
	rec := packagePost(h.NodesUpdate, sess, "1", form)
	if countRows(t, db, `SELECT COUNT(*) FROM caddy_nodes WHERE id=1 AND caddy_version='2.11.4'
		AND modules_probed_at='2020-01-01 00:00:00' AND has_waf=0 AND has_l4=1
		AND has_dns_module=1 AND has_rate_limit=1 AND has_geoip=0`) != 1 {
		t.Fatalf("legacy edit lost node settings: %s", rec.Header().Get("Location"))
	}
	// The same unchecked override on the current form intentionally clears it.
	form.Set("modules_form_version", "1")
	rec = packagePost(h.NodesUpdate, sess, "1", form)
	if countRows(t, db, `SELECT COUNT(*) FROM caddy_nodes WHERE id=1 AND modules_probed_at IS NULL
		AND has_waf=0 AND has_l4=0 AND has_dns_module=0 AND has_rate_limit=0 AND has_geoip=0`) != 1 {
		t.Fatalf("current edit failed to restore fleet defaults: %s", rec.Header().Get("Location"))
	}
}
