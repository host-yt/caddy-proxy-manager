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
		{443, "any", "udp", "none", true},
		{80, "any", "udp", "", true},
		{443, "any", "udp", "v2", false},
		{443, "sni", "udp", "none", false},
		{443, "any", "both", "none", false},
		{2019, "any", "udp", "none", false},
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

func TestStreamsUDPWebPortSuperAdminOnly(t *testing.T) {
	h, owner := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'l4')")
	packageExec(t, db, "INSERT INTO users (id,email,password_hash,role) VALUES (5,'root@example.org','x','super_admin')")
	root := &auth.Session{UserID: 5, Role: "super_admin"}
	form := url.Values{
		"protocol": {"udp"}, "upstream_port": {"51820"}, "backend_ip": {"10.0.0.10"},
		"node_id": {"1"}, "match_mode": {"any"},
	}
	post := func(actor *auth.Session, id, port string, refuse bool) {
		t.Helper()
		form.Set("listen_port", port)
		handler := h.StreamsCreate
		if id != "" {
			handler = h.StreamsUpdate
		}
		loc, _ := url.QueryUnescape(packagePost(handler, actor, id, form).Header().Get("Location"))
		if loc == "" || strings.Contains(loc, "err=") != refuse || (refuse && !strings.Contains(loc, udpWebPortDenied)) {
			t.Fatalf("port %s: refuse=%v, got %s", port, refuse, loc)
		}
	}
	streamID := func(port int) string {
		t.Helper()
		var id string
		if err := db.QueryRow("SELECT id FROM stream_routes WHERE listen_port=?", port).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	post(owner, "", "443", true)
	post(owner, "", "80", true)
	post(owner, "", "51820", false)
	post(owner, streamID(51820), "443", true)
	post(root, "", "80", false)
	// A super admin moves the owner's stream; the owner can still save it.
	post(root, streamID(51820), "443", false)
	post(owner, streamID(443), "443", false)
}

func TestRDPLoginPrefixes(t *testing.T) {
	got, err := rdpLoginPrefixes([]string{" WW ", "ww", "corp/ab", ""})
	if err != nil || fmt.Sprint(got) != "[ww corp/ab]" {
		t.Fatalf("got %v %v", got, err)
	}
	for _, bad := range []string{"w{x}", "a b", "(.*)", "abcdefghijklmnopq"} {
		if _, err := rdpLoginPrefixes([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// share_key holds the joined list, so the list is capped at what it fits.
	many := make([]string, 0, 200)
	for i := range 200 {
		many = append(many, fmt.Sprintf("u%d", i))
	}
	if _, err := rdpLoginPrefixes(many); err == nil {
		t.Error("200 prefixes accepted past the share_key length")
	}
	if got, err := rdpLoginPrefixes(many[:50]); err != nil || len(got) != 50 {
		t.Errorf("50 short prefixes: %d %v", len(got), err)
	}
	if alt := freeLoginPrefix("ww", []string{"ww", "wa"}); alt != "wb" {
		t.Errorf("suggestion = %q", alt)
	}
	if alt := freeLoginPrefix("w", []string{"w", "a"}); alt != "b" {
		t.Errorf("suggestion = %q", alt)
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

func TestStreamsRDPDefaultOwner(t *testing.T) {
	h, owner := packageHandlers(t)
	db := h.DB()
	packageExec(t, db, "INSERT INTO reseller_plan_features VALUES (9,'l4')")
	packageExec(t, db, "INSERT INTO resellers (id,name,slug,status,reseller_plan_id) VALUES (8,'other','other','active',9)")
	packageExec(t, db, "INSERT INTO users (id,email,password_hash,role,reseller_id) VALUES (4,'other@example.org','x','admin',8),(5,'root@example.org','x','super_admin',NULL)")
	other := &auth.Session{UserID: 4, Role: "admin", ResellerID: 8}
	root := &auth.Session{UserID: 5, Role: "super_admin"}
	form := url.Values{
		"protocol": {"tcp"}, "upstream_port": {"3389"}, "backend_ip": {"10.0.0.10"},
		"node_id": {"1"}, "match_mode": {"rdp"},
	}
	post := func(actor *auth.Session, id, port, prefix string, refuse bool) {
		t.Helper()
		form.Set("listen_port", port)
		form.Set("match_values", prefix)
		handler := h.StreamsCreate
		if id != "" {
			handler = h.StreamsUpdate
		}
		rec := packagePost(handler, actor, id, form)
		loc := rec.Header().Get("Location")
		if loc == "" || strings.Contains(loc, "err=") != refuse ||
			(refuse && !strings.Contains(loc, "RDP+listener+unavailable")) {
			t.Fatalf("port %s prefix %q: refuse=%v, got %d %s", port, prefix, refuse, rec.Code, loc)
		}
	}
	post(owner, "", "443", "", false)
	post(other, "", "443", "a", true)
	post(other, "", "80", "a", false)
	var id string
	if err := db.QueryRow("SELECT id FROM stream_routes WHERE listen_port=80").Scan(&id); err != nil {
		t.Fatal(err)
	}
	post(other, id, "443", "a", true)
	post(owner, "", "80", "", true)
	post(owner, "", "443", "b", false)
	post(root, "", "443", "c", false)
	var total, moved int
	if err := db.QueryRow("SELECT COUNT(*), SUM(listen_port=443 AND match_values='a') FROM stream_routes").Scan(&total, &moved); err != nil || total != 4 || moved != 0 {
		t.Fatalf("total=%d moved=%d err=%v", total, moved, err)
	}

	// Repeat the check with the default appearing after the first read.
	packageExec(t, db, "DELETE FROM stream_routes WHERE listen_port=443")
	setMTLSSQLHook(t, func(exec func(string) error, q string) error {
		if q == streamRDPRowSQL {
			return exec(`INSERT INTO stream_routes (service_id,caddy_node_id,protocol,listen_port,upstream_port,match_mode,share_key)
				VALUES (1,1,'tcp',443,3389,'rdp','rdp:*')`)
		}
		return nil
	})
	post(other, id, "443", "a", true)
}
