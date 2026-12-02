package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestReservedListenPortMsg(t *testing.T) {
	for _, tc := range []struct {
		port              int
		mode, proto, ppIn string
		ok                bool
	}{
		{443, "rdp", "tcp", "none", true},
		{80, "rdp", "tcp", "none", true},
		{443, "any", "tcp", "none", false},
		{443, "sni", "tcp", "none", false},
		{443, "rdp", "udp", "none", false},
		{443, "rdp", "both", "none", false},
		{80, "rdp", "tcp", "v1", false},
		{2019, "rdp", "tcp", "none", false},
		{3389, "any", "udp", "v2", true},
	} {
		if got := reservedListenPortMsg(tc.port, tc.mode, tc.proto, tc.ppIn) == ""; got != tc.ok {
			t.Errorf("%+v: ok=%v", tc, got)
		}
	}
}

func TestStreamsRDPSharedPort(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)
	h.Routes.Layer4ModuleAvailable = true
	ctx := middleware.ContextWithSession(context.Background(), &auth.Session{UserID: 1, Role: "super_admin"})

	create := func(port, mode, proto string) string {
		form := url.Values{
			"protocol": {proto}, "listen_port": {port}, "upstream_port": {"3389"},
			"backend_ip": {"10.0.0.10"}, "node_id": {"1"}, "match_mode": {mode},
		}
		req := httptest.NewRequest(http.MethodPost, "/admin/streams", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.StreamsCreate(rec, req.WithContext(ctx))
		return rec.Header().Get("Location")
	}
	count := func(port int) int {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM stream_routes WHERE listen_port = ?`, port).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if loc := create("443", "any", "tcp"); !strings.Contains(loc, "err=") || count(443) != 0 {
		t.Fatalf("plain stream took 443: %s", loc)
	}
	if loc := create("443", "rdp", "udp"); !strings.Contains(loc, "err=") || count(443) != 0 {
		t.Fatalf("udp rdp took 443: %s", loc)
	}
	if loc := create("443", "rdp", "tcp"); strings.Contains(loc, "err=") || count(443) != 1 {
		t.Fatalf("rdp on 443 rejected: %s", loc)
	}
	if loc := create("443", "rdp", "tcp"); !strings.Contains(loc, "err=") || count(443) != 1 {
		t.Fatalf("second rdp on the same node+port accepted: %s", loc)
	}
	if loc := create("80", "rdp", "tcp"); strings.Contains(loc, "err=") || count(80) != 1 {
		t.Fatalf("rdp on 80 rejected: %s", loc)
	}

	var id string
	if err := db.QueryRow(`SELECT id FROM stream_routes WHERE listen_port = 443`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	update := func(mode string) string {
		form := url.Values{"match_mode": {mode}}
		req := httptest.NewRequest(http.MethodPost, "/admin/streams/"+id+"/edit", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", id)
		rec := httptest.NewRecorder()
		h.StreamsUpdate(rec, req.WithContext(context.WithValue(ctx, chi.RouteCtxKey, rctx)))
		return rec.Header().Get("Location")
	}
	mode := func() string {
		var m string
		if err := db.QueryRow(`SELECT match_mode FROM stream_routes WHERE id = ?`, id).Scan(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if loc := update("any"); !strings.Contains(loc, "err=") || mode() != "rdp" {
		t.Fatalf("mode change kept port 443: %s (mode %s)", loc, mode())
	}
	if loc := update("rdp"); strings.Contains(loc, "err=") {
		t.Fatalf("saving an unchanged rdp stream on 443 failed: %s", loc)
	}
}
