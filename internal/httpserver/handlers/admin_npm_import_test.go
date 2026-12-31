package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

// newNpmTestDB supplies one approved node, ownership and duplicate checks.
func newNpmTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	stmts := []string{
		`CREATE TABLE caddy_nodes (id INTEGER PRIMARY KEY, node_group_id INTEGER,
			approved_at TIMESTAMP NULL, is_enabled INTEGER,
			public_ip TEXT, wg_ip TEXT, api_url TEXT, public_hostname TEXT, tunnel_subnet TEXT, tunnel_enabled INTEGER DEFAULT 0)`,
		`CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, user_id INTEGER)`,
		`CREATE TABLE customer_wg_peer (node_id INTEGER, client_id INTEGER, assigned_ip TEXT)`,
		`CREATE TABLE routes (id INTEGER PRIMARY KEY, domain TEXT, domain_verified INTEGER)`,
		`INSERT INTO caddy_nodes VALUES (1, 1, CURRENT_TIMESTAMP, 1, '', '', '', '', '', 0)`,
		`INSERT INTO routes VALUES (1, 'taken.example', 1)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("schema %q: %v", s, err)
		}
	}
	return db
}

func npmDryRun(t *testing.T, db *sql.DB, backup npmBackup) npmImportResult {
	t.Helper()
	h := &AdminHandlers{
		DB:     func() *sql.DB { return db },
		Logger: slog.Default(),
		Routes: &routes.Service{},
	}
	req := httptest.NewRequest("POST", "/admin/tools/npm-import", nil)
	req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 1, Role: "super_admin"}))
	return h.runNpmImport(req, backup, true)
}

func findItem(items []npmImportItem, name, action string) *npmImportItem {
	for i := range items {
		if items[i].Name == name && items[i].Action == action {
			return &items[i]
		}
	}
	return nil
}

func TestNpmImportChecksTunnelBeforeCreatingService(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (2, 'b@b.c', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 2, 'other')`,
		`INSERT INTO customer_wg_peer (client_id, node_id, name, assigned_ip, status)
		   VALUES (2, 1, 'other', '100.96.0.7', 'active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	h := &AdminHandlers{
		DB:     func() *sql.DB { return db },
		Logger: slog.Default(),
		Routes: &routes.Service{DB: db, Logger: slog.Default()},
	}
	req := httptest.NewRequest("POST", "/admin/tools/npm-import", nil)
	req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 1, Role: "super_admin"}))
	backup := npmBackup{ProxyHosts: []npmProxyHost{
		{DomainNames: []string{"foreign.example"}, ForwardHost: "100.96.0.7", ForwardPort: 8080, Enabled: 1},
	}}
	for _, dryRun := range []bool{true, false} {
		res := h.runNpmImport(req, backup, dryRun)
		if res.Skipped != 1 || res.Imported != 0 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], routes.ErrForeignTunnel.Error()) {
			t.Fatalf("dry run %v: %+v", dryRun, res)
		}
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM services").Scan(&count); err != nil || count != 1 {
			t.Fatalf("dry run %v: services=%d, err=%v", dryRun, count, err)
		}
	}
	if _, err := db.Exec("UPDATE customer_wg_peer SET client_id = 1"); err != nil {
		t.Fatal(err)
	}
	if res := h.runNpmImport(req, backup, true); res.Imported != 1 {
		t.Fatalf("self-client's own peer should pass preview: %+v", res)
	}
}

// A dry run must report what a real import would do and write nothing.
func TestNpmImport_DryRunReportsWithoutWriting(t *testing.T) {
	db := newNpmTestDB(t)
	backup := npmBackup{
		ProxyHosts: []npmProxyHost{
			{DomainNames: []string{"app.example"}, ForwardScheme: "http", ForwardHost: "10.9.9.9", ForwardPort: 8080, Enabled: 1},
			{DomainNames: []string{"taken.example"}, ForwardHost: "10.9.9.9", ForwardPort: 8080, Enabled: 1},
			{DomainNames: []string{"off.example"}, ForwardHost: "10.9.9.9", ForwardPort: 80, Enabled: 0},
		},
		RedirectionHosts: []npmRedirectHost{
			{DomainNames: []string{"old.example"}, ForwardScheme: "auto", ForwardDomainName: "new.example",
				ForwardHTTPCode: 301, Enabled: 1},
		},
	}
	res := npmDryRun(t, db, backup)

	if !res.DryRun {
		t.Fatal("result not marked as a dry run")
	}
	if len(res.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", res.Errors)
	}
	if it := findItem(res.Items, "app.example", npmActionImported); it == nil {
		t.Errorf("proxy host not planned for import: %+v", res.Items)
	} else if !strings.Contains(it.Detail, "10.9.9.9:8080") {
		t.Errorf("detail does not name the backend: %q", it.Detail)
	}
	if findItem(res.Items, "taken.example", npmActionSkipped) == nil {
		t.Error("already-mapped domain not reported as skipped")
	}
	if findItem(res.Items, "off.example", npmActionSkipped) == nil {
		t.Error("disabled host not reported as skipped")
	}
	if it := findItem(res.Items, "old.example", npmActionImported); it == nil {
		t.Error("redirect not planned for import")
	} else if !strings.Contains(it.Detail, "https://new.example") {
		t.Errorf("redirect target wrong: %q", it.Detail)
	}

	// Nothing may have been written: no client/service/plan rows, no routes.
	var routeCount int
	if err := db.QueryRow("SELECT COUNT(*) FROM routes").Scan(&routeCount); err != nil {
		t.Fatalf("count routes: %v", err)
	}
	if routeCount != 1 {
		t.Errorf("dry run wrote routes: %d rows (want the 1 pre-existing)", routeCount)
	}
}

// Sections the panel cannot reproduce must be reported, not dropped silently.
func TestNpmImport_ReportsUnsupportedSections(t *testing.T) {
	db := newNpmTestDB(t)
	backup := npmBackup{
		Streams: []npmStream{
			{IncomingPort: 5432, ForwardingHost: "10.1.1.1", ForwardingPort: 5432, TCPForwarding: true, Enabled: 1},
			{IncomingPort: 9999, ForwardingHost: "10.1.1.2", ForwardingPort: 9999, Enabled: 0}, // disabled: no line
		},
		AccessLists:  []npmAccessList{{Name: "staff"}},
		Certificates: []npmCertificate{{Provider: "other", NiceName: "wildcard"}, {Provider: "letsencrypt", NiceName: "le"}},
		DeadHosts:    []npmDeadHost{{DomainNames: []string{"gone.example"}, Enabled: 1}},
	}
	res := npmDryRun(t, db, backup)

	for _, want := range []string{":5432", "staff", "wildcard", "gone.example"} {
		if findItem(res.Items, want, npmActionManual) == nil {
			t.Errorf("%q not reported as needing manual action: %+v", want, res.Items)
		}
	}
	if findItem(res.Items, ":9999", npmActionManual) != nil {
		t.Error("disabled stream reported")
	}
	if findItem(res.Items, "le", npmActionManual) != nil {
		t.Error("a Let's Encrypt certificate needs no manual action; the panel issues its own")
	}
	if res.Manual != 4 {
		t.Errorf("manual count = %d, want 4", res.Manual)
	}
}

// An access-list host has no translated protection: the report must say it
// lands disabled, so the operator knows it is not serving yet.
func TestNpmImport_AccessListHostImportedDisabled(t *testing.T) {
	db := newNpmTestDB(t)
	res := npmDryRun(t, db, npmBackup{ProxyHosts: []npmProxyHost{
		{DomainNames: []string{"guarded.example"}, ForwardHost: "10.9.9.9", ForwardPort: 8080, Enabled: 1, AccessListID: 3},
		{DomainNames: []string{"open.example"}, ForwardHost: "10.9.9.9", ForwardPort: 8080, Enabled: 1},
	}})
	if it := findItem(res.Items, "guarded.example", npmActionImported); it == nil || !strings.Contains(it.Detail, "disabled") {
		t.Errorf("access-list host not reported as imported disabled: %+v", res.Items)
	}
	if it := findItem(res.Items, "open.example", npmActionImported); it == nil || strings.Contains(it.Detail, "disabled") {
		t.Errorf("plain host wrongly held: %+v", res.Items)
	}
}

// Per-host NPM settings the importer cannot carry over become manual lines.
func TestNpmImport_ProxyHostNotes(t *testing.T) {
	notes := proxyHostNotes(npmProxyHost{
		AdvancedConfig: "proxy_set_header X-Foo bar;",
		Locations:      []npmLocation{{Path: "/api"}},
		AccessListID:   3,
		CertificateID:  "12",
		CachingEnabled: true,
		BlockExploits:  true,
		HSTSEnabled:    true,
	})
	if len(notes) != 7 {
		t.Fatalf("got %d notes, want 7: %v", len(notes), notes)
	}
	if n := proxyHostNotes(npmProxyHost{CertificateID: "0"}); len(n) != 0 {
		t.Errorf("plain host produced notes: %v", n)
	}
}

// domainAlreadyMapped is what makes the dry run predict a duplicate rejection.
func TestNpmImport_DomainAlreadyMapped(t *testing.T) {
	db := newNpmTestDB(t)
	ctx := context.Background()
	if !domainAlreadyMapped(ctx, db, "TAKEN.example") {
		t.Error("existing domain not detected (case-insensitive)")
	}
	if _, err := db.Exec("UPDATE routes SET domain_verified=0"); err != nil {
		t.Fatal(err)
	}
	if domainAlreadyMapped(ctx, db, "taken.example") {
		t.Error("pending claim reported as mapped")
	}
	if domainAlreadyMapped(ctx, db, "free.example") {
		t.Error("unknown domain reported as mapped")
	}
}

// Upload strings repeated per domain must not multiply into the report: a long
// redirect target is refused, and every report line is size-capped.
func TestNpmImport_ReportSizeBounded(t *testing.T) {
	db := newNpmTestDB(t)
	domains := make([]string, 50)
	for i := range domains {
		domains[i] = "d" + strings.Repeat("x", 10) + ".example"
	}
	res := npmDryRun(t, db, npmBackup{RedirectionHosts: []npmRedirectHost{
		{DomainNames: domains, ForwardDomainName: strings.Repeat("a", 64<<10), Enabled: 1},
		{DomainNames: []string{strings.Repeat("n", 64<<10) + ".example"}, ForwardDomainName: "ok.example", Enabled: 1},
	}})
	if res.Imported != 1 || res.Skipped != 1 {
		t.Fatalf("imported=%d skipped=%d, want 1/1: long target must be refused once", res.Imported, res.Skipped)
	}
	for _, it := range res.Items {
		if len(it.Name) > npmMaxReportField+3 || len(it.Detail) > npmMaxReportField+3 {
			t.Fatalf("report line not clipped: name %d bytes, detail %d bytes", len(it.Name), len(it.Detail))
		}
	}
}

func TestNpmImportMixedFlags(t *testing.T) {
	var backup npmBackup
	if err := json.Unmarshal([]byte(`{
		"proxy_hosts":[{"enabled":true,"ssl_forced":1,"caching_enabled":0}],
		"redirection_hosts":[{"enabled":false,"preserve_path":1}],
		"streams":[{"enabled":1,"tcp_forwarding":1,"udp_forwarding":false}],
		"access_lists":[{"satisfy_any":0}]
	}`), &backup); err != nil {
		t.Fatal(err)
	}
	ph, rh, stream := backup.ProxyHosts[0], backup.RedirectionHosts[0], backup.Streams[0]
	if ph.Enabled != 1 || rh.Enabled != 0 || stream.Enabled != 1 ||
		!bool(ph.SSLForced) || bool(ph.CachingEnabled) || !bool(rh.PreservePath) ||
		!bool(stream.TCPForwarding) || bool(stream.UDPForwarding) || bool(backup.AccessLists[0].SatisfyAny) {
		t.Fatalf("unexpected flags: %+v", backup)
	}
	if err := json.Unmarshal([]byte(`{"proxy_hosts":[{"enabled":2}]}`), &backup); err == nil {
		t.Fatal("invalid flag accepted")
	}
}
