package handlers

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestStreamsCreateRejectsForeignPoolMember(t *testing.T) {
	db := hostTunnelPlacementDB(t)
	h := editFormHandlers(t, db)
	h.Routes.Layer4ModuleAvailable = true
	form := url.Values{
		"protocol": {"tcp"}, "listen_port": {"15500"}, "upstream_port": {"10001"},
		"backend_ip": {"10.9.9.9"}, "node_id": {"1"},
		"upstreams_raw": {"10.0.0.11:9000\n100.96.0.7:9000"},
	}
	req := httptest.NewRequest(http.MethodPost, "/admin/streams", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := middleware.ContextWithSession(t.Context(), &auth.Session{UserID: 1, Role: "super_admin"})
	rec := httptest.NewRecorder()
	h.StreamsCreate(rec, req.WithContext(ctx))
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, url.QueryEscape(routes.ErrForeignTunnel.Error())) {
		t.Fatalf("expected foreign upstream refusal, got %s", loc)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM stream_routes").Scan(&count); err != nil || count != 0 {
		t.Fatalf("stream count=%d, err=%v", count, err)
	}
}

// A failure partway through the upstream list must leave neither the stream
// nor any earlier upstreams behind, and must not report success.
func TestStreamsCreateRollsBackOnUpstreamFailure(t *testing.T) {
	db := mtlsTLSEditDB(t)
	if _, err := db.Exec(`CREATE TRIGGER fail_second_upstream BEFORE INSERT ON stream_upstreams
		WHEN NEW.address = '10.0.0.12:9000' BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatalf("trigger: %v", err)
	}
	h := editFormHandlers(t, db)
	var logs strings.Builder
	h.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	h.Routes.Layer4ModuleAvailable = true

	form := url.Values{
		"protocol": {"tcp"}, "listen_port": {"15500"}, "upstream_port": {"9000"},
		"backend_ip": {"10.0.0.10"}, "node_id": {"1"}, "lb_policy": {"round_robin"},
		"upstreams_raw": {"10.0.0.11:9000\n10.0.0.12:9000\n10.0.0.13:9000"},
	}
	req := httptest.NewRequest(http.MethodPost, "/admin/streams", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := middleware.ContextWithSession(context.Background(), &auth.Session{UserID: 1, Role: "super_admin"})
	rec := httptest.NewRecorder()
	h.StreamsCreate(rec, req.WithContext(ctx))

	var routes, ups int
	if err := db.QueryRow(`SELECT COUNT(*) FROM stream_routes WHERE listen_port = 15500`).Scan(&routes); err != nil {
		t.Fatalf("count routes: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM stream_upstreams`).Scan(&ups); err != nil {
		t.Fatalf("count upstreams: %v", err)
	}
	if routes != 0 || ups != 0 {
		t.Errorf("partial create committed: routes=%d upstreams=%d", routes, ups)
	}
	if loc := rec.Header().Get("Location"); strings.Contains(loc, "created") {
		t.Errorf("reported success after upstream failure: %s", loc)
	}
	if !strings.Contains(logs.String(), "boom") {
		t.Errorf("missing upstream failure in server log: %s", logs.String())
	}
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || loc != "/admin/streams?err=could+not+create+stream" {
		t.Errorf("expected a generic failure redirect, got %d %q", rec.Code, loc)
	}
}

func TestStreamHostMatchersOnCreateAndUpdate(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)
	h.Routes.Layer4ModuleAvailable = true
	sess := &auth.Session{UserID: 1, Role: "super_admin"}
	packageExec(t, db, `INSERT INTO stream_routes (id,service_id,caddy_node_id,protocol,listen_port,upstream_port)
		VALUES (5,1,1,'tcp',15000,9000)`)
	form := url.Values{
		"listen_port": {"15001"}, "upstream_port": {"9000"}, "backend_ip": {"10.0.0.10"}, "node_id": {"1"},
	}
	for _, mode := range []string{"sni", "http_host"} {
		form.Set("match_mode", mode)
		for _, raw := range []string{"", "bad host", "db.example:80", "DB.example,db.example"} {
			form.Set("match_values", raw)
			for _, rec := range []*httptest.ResponseRecorder{
				packagePost(h.StreamsCreate, sess, "", form),
				packagePost(h.StreamsUpdate, sess, "5", form),
			} {
				if loc := rec.Header().Get("Location"); !strings.Contains(loc, "err=") {
					t.Fatalf("%s %q accepted: %s", mode, raw, loc)
				}
			}
		}
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM stream_routes WHERE listen_port=15001").Scan(&n); err != nil || n != 0 {
		t.Fatalf("unexpected writes: count=%d err=%v", n, err)
	}
	form.Set("match_values", "DB.Example,*.example.org")
	form.Set("upstreams_raw", "10.0.0.5:+80")
	rec := packagePost(h.StreamsUpdate, sess, "5", form)
	var values, address string
	if err := db.QueryRow(`SELECT match_values, address FROM stream_routes s JOIN stream_upstreams u ON u.stream_route_id=s.id
		WHERE s.id=5`).Scan(&values, &address); err != nil || values != "db.example,*.example.org" || address != "10.0.0.5:80" {
		t.Fatalf("saved %q %q err=%v redirect=%s", values, address, err, rec.Header().Get("Location"))
	}
}

func TestStreamsCreateChecksTunnelBeforeProvisioning(t *testing.T) {
	db := hostTunnelPlacementDB(t)
	if _, err := db.Exec(`INSERT INTO customer_wg_peer (node_id, client_id, name, assigned_ip)
	    VALUES (1, 2, 'extra', '100.96.0.3')`); err != nil {
		t.Fatal(err)
	}
	h := editFormHandlers(t, db)
	h.Routes.Layer4ModuleAvailable = true
	listen := "15500"
	post := func(host, extra string) string {
		form := url.Values{
			"protocol": {"tcp"}, "listen_port": {listen}, "upstream_port": {"9000"},
			"backend_ip": {host}, "node_id": {"1"}, "upstreams_raw": {extra},
		}
		req := httptest.NewRequest(http.MethodPost, "/admin/streams", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ctx := middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 1, Role: "super_admin"})
		rec := httptest.NewRecorder()
		h.StreamsCreate(rec, req.WithContext(ctx))
		return rec.Header().Get("Location")
	}
	if loc := post("100.96.0.3", ""); !strings.Contains(loc, "tunnel+address") {
		t.Fatalf("primary: %s", loc)
	}
	if loc := post("100.96.0.4", "100.96.0.3:9000"); !strings.Contains(loc, "tunnel+address") {
		t.Fatalf("extra: %s", loc)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM services").Scan(&n); err != nil || n != 1 {
		t.Fatalf("services after refusal = %d err=%v", n, err)
	}
	if loc := post("100.96.0.4", ""); strings.Contains(loc, "err=") {
		t.Fatalf("own: %s", loc)
	}
	if _, err := db.Exec("UPDATE users SET role='super_admin' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	listen = "15501"
	if loc := post("100.96.0.3", "100.96.0.3:9001"); !strings.Contains(loc, "created") {
		t.Fatalf("operator self-client: %s", loc)
	}
}
