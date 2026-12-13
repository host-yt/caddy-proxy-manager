package handlers

import (
	"context"
	"fmt"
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

	create := func(port, mode, proto, prefixes string) string {
		form := url.Values{
			"protocol": {proto}, "listen_port": {port}, "upstream_port": {"3389"},
			"backend_ip": {"10.0.0.10"}, "node_id": {"1"}, "match_mode": {mode}, "match_values": {prefixes},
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

	if loc := create("443", "any", "tcp", ""); !strings.Contains(loc, "err=") || count(443) != 0 {
		t.Fatalf("plain stream took 443: %s", loc)
	}
	if loc := create("443", "rdp", "udp", ""); !strings.Contains(loc, "err=") || count(443) != 0 {
		t.Fatalf("udp rdp took 443: %s", loc)
	}
	if loc := create("443", "rdp", "tcp", ""); strings.Contains(loc, "err=") || count(443) != 1 {
		t.Fatalf("rdp on 443 rejected: %s", loc)
	}
	if loc := create("443", "rdp", "tcp", ""); !strings.Contains(loc, "err=") || count(443) != 1 {
		t.Fatalf("second rdp on the same node+port accepted: %s", loc)
	}
	if loc := create("80", "rdp", "tcp", ""); strings.Contains(loc, "err=") || count(80) != 1 {
		t.Fatalf("rdp on 80 rejected: %s", loc)
	}

	var longPrefixes []string
	for i := range 16 {
		longPrefixes = append(longPrefixes, fmt.Sprintf("prefix%010d", i))
	}
	oversized := strings.Join(longPrefixes, ",")
	if loc := create("443", "rdp", "tcp", oversized); !strings.Contains(loc, "251") || count(443) != 1 {
		t.Fatalf("oversized RDP list was not rejected on create: %s", loc)
	}

	var id string
	if err := db.QueryRow(`SELECT id FROM stream_routes WHERE listen_port = 443`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	update := func(mode, prefixes string) string {
		form := url.Values{"match_mode": {mode}, "match_values": {prefixes}}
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
	if loc := update("any", ""); !strings.Contains(loc, "err=") || mode() != "rdp" {
		t.Fatalf("mode change kept port 443: %s (mode %s)", loc, mode())
	}
	if loc := update("rdp", ""); strings.Contains(loc, "err=") {
		t.Fatalf("saving an unchanged rdp stream on 443 failed: %s", loc)
	}
	if loc := update("rdp", oversized); !strings.Contains(loc, "251") {
		t.Fatalf("oversized RDP list was not rejected on update: %s", loc)
	}
	var saved string
	if err := db.QueryRow(`SELECT match_values FROM stream_routes WHERE id = ?`, id).Scan(&saved); err != nil || saved != "" {
		t.Fatalf("rejected update changed the stored prefixes: %q, %v", saved, err)
	}
}

func TestRDPLoginPrefixes(t *testing.T) {
	got, err := rdpLoginPrefixes(t.Context(), " WW ,ww\r\ncorp/ab, ,")
	if err != nil || fmt.Sprint(got) != "[ww corp/ab]" {
		t.Fatalf("got %v %v", got, err)
	}
	for _, bad := range []string{"w{x}", "a b", "(.*)", "abcdefghijklmnopq"} {
		if _, err := rdpLoginPrefixes(t.Context(), bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if alt := freeLoginPrefix("ww", []string{"ww", "wa"}); alt != "wb" {
		t.Errorf("suggestion = %q", alt)
	}
	if alt := freeLoginPrefix("w", []string{"w", "a"}); alt != "b" {
		t.Errorf("suggestion = %q", alt)
	}
}

func TestRDPLoginPrefixBudget(t *testing.T) {
	var prefixes []string
	for i := range 14 {
		prefixes = append(prefixes, fmt.Sprintf("prefix%010d", i))
	}
	prefixes = append(prefixes, "abcdefghijklm") // 14*17 + 13 = 251 CSV bytes.
	raw := strings.Join(prefixes, ",")
	got, err := rdpLoginPrefixes(t.Context(), raw+"\nPREFIX0000000000")
	if err != nil || strings.Join(got, ",") != raw || len(streamShareKey("rdp", 443, got)) != 255 {
		t.Fatalf("list at the key budget with a duplicate: %v, %v", got, err)
	}
	if got, err := rdpLoginPrefixes(t.Context(), raw+"n"); err == nil || got != nil {
		t.Fatalf("list one byte over the budget returned %v, %v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := rdpLoginPrefixes(ctx, raw); err != context.Canceled || got != nil {
		t.Fatalf("cancelled parse returned %v, %v", got, err)
	}
}

// Prefixes are unique across the whole proxy: no equal or overlapping prefix
// on any node or port, and one default (prefix-less) RDP stream per node+port.
func TestStreamsRDPLoginPrefixClash(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := editFormHandlers(t, db)
	h.Routes.Layer4ModuleAvailable = true
	ctx := middleware.ContextWithSession(context.Background(), &auth.Session{UserID: 1, Role: "super_admin"})
	create := func(port, prefixes string) string {
		form := url.Values{
			"protocol": {"tcp"}, "listen_port": {port}, "upstream_port": {"3389"},
			"backend_ip": {"10.0.0.10"}, "node_id": {"1"}, "match_mode": {"rdp"}, "match_values": {prefixes},
		}
		req := httptest.NewRequest(http.MethodPost, "/admin/streams", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.StreamsCreate(rec, req.WithContext(ctx))
		loc, _ := url.QueryUnescape(rec.Header().Get("Location"))
		return loc
	}
	for _, tc := range []struct {
		port, prefixes string
		ok             bool
		want           string
	}{
		{"443", "ww", true, ""},
		{"443", "", true, ""},            // default stream on the port
		{"443", "", false, "default"},    // second default
		{"443", "WW", false, "overlaps"}, // same prefix, other case
		{"80", "w", false, "overlaps"},   // overlaps "ww", other port
		{"80", "wwa", false, "try"},      // overlap gets a suggestion
		{"80", "wa", true, ""},
		{"13389", "zz", false, "only used on the shared ports"},
	} {
		loc := create(tc.port, tc.prefixes)
		if ok := !strings.Contains(loc, "err="); ok != tc.ok || !strings.Contains(loc, tc.want) {
			t.Errorf("%s %q: ok=%v loc=%s", tc.port, tc.prefixes, ok, loc)
		}
	}
}
