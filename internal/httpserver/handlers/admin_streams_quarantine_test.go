package handlers

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// quarantineTestDB builds the minimal schema the stream write path touches on
// an in-memory SQLite DB, so the un-quarantine logic is covered without MySQL.
func quarantineTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })

	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	stmts := []string{
		`CREATE TABLE caddy_nodes (id INTEGER PRIMARY KEY, public_ip TEXT, wg_ip TEXT, approved_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		   api_url TEXT, public_hostname TEXT, tunnel_subnet TEXT, tunnel_enabled INTEGER DEFAULT 0)`,
		`CREATE TABLE settings ("key" TEXT PRIMARY KEY, value TEXT)`,
		`CREATE TABLE services (id INTEGER PRIMARY KEY, client_id INTEGER, backend_ip TEXT)`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, user_id INTEGER, reseller_id INTEGER)`,
		`CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT, reseller_id INTEGER, is_restricted INTEGER)`,
		`CREATE TABLE customer_wg_peer (node_id INTEGER, client_id INTEGER, assigned_ip TEXT)`,
		`CREATE TABLE stream_routes (id INTEGER PRIMARY KEY, service_id INTEGER, caddy_node_id INTEGER,
		   protocol TEXT, listen_port INTEGER, upstream_port INTEGER, status TEXT,
		   match_mode TEXT, match_values TEXT, share_key TEXT, lb_policy TEXT,
		   proxy_proto_in TEXT, proxy_proto_out TEXT, proxy_proto_trusted TEXT, cidr_allow TEXT, cidr_deny TEXT,
		   backend_ip_override TEXT, quarantined_at TIMESTAMP, quarantine_reason TEXT, revision INTEGER NOT NULL DEFAULT 0,
		   updated_at TIMESTAMP)`,
		`CREATE TABLE stream_upstreams (id INTEGER PRIMARY KEY, stream_route_id INTEGER,
		   address TEXT, weight INTEGER, sort_order INTEGER)`,
		`CREATE TABLE stream_rdp_lock (id INTEGER PRIMARY KEY)`,
		`INSERT INTO stream_rdp_lock (id) VALUES (1)`,
		`INSERT INTO caddy_nodes (id, public_ip, wg_ip, api_url, public_hostname, tunnel_subnet)
		 VALUES (1, '203.0.113.7', '10.66.0.5', 'http://10.66.0.5:2019', 'node1.example.com', '')`,
		`INSERT INTO services (id, client_id, backend_ip) VALUES (1, 1, '10.0.0.5')`,
		`INSERT INTO stream_routes (id, service_id, caddy_node_id, protocol, listen_port,
		   upstream_port, status, quarantined_at, quarantine_reason)
		 VALUES (1, 1, 1, 'tcp', 5000, 2019, 'active', '2026-07-01 00:00:00',
		         'migration 00137: upstream port 2019 is the node admin API')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("schema %q: %v", s, err)
		}
	}
	return db
}

// quarantineState returns (quarantined, reason) for a stream.
func quarantineState(t *testing.T, db *sql.DB, id int64) (bool, string) {
	t.Helper()
	var at sql.NullString
	var reason sql.NullString
	if err := db.QueryRow(
		"SELECT quarantined_at, quarantine_reason FROM stream_routes WHERE id = ?", id).
		Scan(&at, &reason); err != nil {
		t.Fatalf("read quarantine state: %v", err)
	}
	return at.Valid && at.String != "", reason.String
}

func testStreamUpdate(dest streamDestination) streamUpdate {
	return streamUpdate{
		NodeID: 1, ClientID: 1, Protocol: "tcp", ListenPort: 5000,
		MatchMode: "any", LBPolicy: "round_robin",
		ProxyProtoIn: "none", ProxyProtoOut: "none",
		Dest: dest, ServiceBackendIP: "10.0.0.5",
	}
}

func TestStreamTunnelOwnershipOnSaveAndRecheck(t *testing.T) {
	db := quarantineTestDB(t)
	ctx, logger := t.Context(), slog.Default()
	for _, q := range []string{
		`INSERT INTO customer_wg_peer VALUES (1, 2, '100.96.0.3'), (1, 1, '100.96.0.4'), (2, 2, '100.96.0.4')`,
		`UPDATE stream_routes SET upstream_port = 8080, backend_ip_override = '100.96.0.3' WHERE id = 1`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for _, dest := range []streamDestination{
		{BackendIP: "100.96.0.3", UpstreamPort: 8080},
		{BackendIP: "::ffff:100.96.0.3", UpstreamPort: 8080},
		{BackendIP: "100.96.0.4", UpstreamPort: 8080, Upstreams: []upstreamEntry{
			{Address: "100.96.0.4:80", Weight: 1}, {Address: "[::ffff:100.96.0.3]:80", Weight: 1},
		}},
	} {
		if err := saveStreamUpdate(ctx, db, logger, 1, testStreamUpdate(dest)); !errors.Is(err, routes.ErrForeignTunnel) {
			t.Fatalf("save of %+v: %v", dest, err)
		}
		if q, _ := quarantineState(t, db, 1); !q {
			t.Fatal("foreign destination cleared quarantine on save")
		}
	}
	wantParked := func() {
		t.Helper()
		cleared, reason, err := recheckStreamQuarantine(ctx, db, logger, 1)
		if err != nil || cleared || reason != routes.ErrForeignTunnel.Error() {
			t.Fatalf("recheck cleared=%v reason=%q err=%v", cleared, reason, err)
		}
		if q, stored := quarantineState(t, db, 1); !q || stored != reason {
			t.Fatalf("stored quarantine=%v reason=%q", q, stored)
		}
	}
	wantParked()
	if _, err := db.Exec(`UPDATE stream_routes SET backend_ip_override = NULL WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO stream_upstreams (stream_route_id, address, weight) VALUES (1, '100.96.0.3:80', 1)`); err != nil {
		t.Fatal(err)
	}
	wantParked()
	// Saving the pool also screens the stored primary. The member belongs
	// to this client on node 1 despite the different owner on node 2.
	safe := testStreamUpdate(streamDestination{BackendIP: "100.96.0.3", UpstreamPort: 8080,
		Upstreams: []upstreamEntry{{Address: "100.96.0.4:80", Weight: 1}}})
	safe.Revision = 2 // both failed rechecks updated the quarantine reason
	if err := saveStreamUpdate(ctx, db, logger, 1, safe); !errors.Is(err, routes.ErrForeignTunnel) {
		t.Fatalf("pool hid foreign primary: %v", err)
	}
	safe.Dest.BackendIP = "::ffff:100.96.0.4"
	if err := saveStreamUpdate(ctx, db, logger, 1, safe); err != nil {
		t.Fatal(err)
	}
	if q, _ := quarantineState(t, db, 1); q {
		t.Fatal("safe pool did not clear quarantine")
	}
	if err := saveStreamUpdate(ctx, db, logger, 1, safe); err == nil {
		t.Fatal("stale edit accepted")
	}
	if _, err := db.Exec(`UPDATE stream_routes SET quarantined_at = CURRENT_TIMESTAMP WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if cleared, reason, err := recheckStreamQuarantine(ctx, db, logger, 1); !cleared || err != nil {
		t.Fatalf("safe pool failed recheck: %q, %v", reason, err)
	}
}

// The operator fixes the destination: the same save that stores it must lift
// the quarantine, otherwise the stream is stuck forever.
func TestSaveStreamUpdateClearsQuarantineOnSafeDestination(t *testing.T) {
	db := quarantineTestDB(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	if q, reason := quarantineState(t, db, 1); !q || reason == "" {
		t.Fatalf("fixture must start quarantined with a reason, got %v %q", q, reason)
	}
	err := saveStreamUpdate(context.Background(), db, logger, 1,
		testStreamUpdate(streamDestination{BackendIP: "10.0.0.5", UpstreamPort: 8080}))
	if err != nil {
		t.Fatalf("save with safe destination: %v", err)
	}
	if q, reason := quarantineState(t, db, 1); q || reason != "" {
		t.Errorf("quarantine not cleared: quarantined=%v reason=%q", q, reason)
	}
	var port int
	if err := db.QueryRow("SELECT upstream_port FROM stream_routes WHERE id = 1").Scan(&port); err != nil || port != 8080 {
		t.Errorf("destination not persisted: port=%d err=%v", port, err)
	}
}

// The listener check runs again inside the save's transaction (under the
// reservation lock), so a port taken after the handler's pre-check - here a
// "both" stream, which no unique key separates from tcp - is still refused.
// Whether the port changes comes from the row read in the transaction, not
// from the caller: a handler that saw port 6000 before a concurrent edit moved
// the stream away must still be checked.
func TestSaveStreamUpdateRechecksListenerInTx(t *testing.T) {
	db := quarantineTestDB(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := db.Exec(`INSERT INTO stream_routes (id, service_id, caddy_node_id, protocol, listen_port, upstream_port, status)
		VALUES (2, 1, 1, 'both', 6000, 8080, 'active')`); err != nil {
		t.Fatal(err)
	}
	u := testStreamUpdate(streamDestination{BackendIP: "10.0.0.5", UpstreamPort: 8080})
	u.NodeID, u.Protocol, u.ListenPort = 1, "tcp", 6000
	if err := saveStreamUpdate(context.Background(), db, logger, 1, u); err == nil || !strings.Contains(err.Error(), "already mapped") {
		t.Fatalf("overlapping listener saved: %v", err)
	}
	var port int
	if err := db.QueryRow("SELECT listen_port FROM stream_routes WHERE id = 1").Scan(&port); err != nil || port != 5000 {
		t.Errorf("listen_port = %d (err %v), want 5000 kept", port, err)
	}
}

// Editing to another unsafe destination must be refused and leave the row parked.
func TestSaveStreamUpdateKeepsQuarantineOnUnsafeDestination(t *testing.T) {
	db := quarantineTestDB(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	cases := []struct {
		name string
		dest streamDestination
	}{
		{"admin api port", streamDestination{BackendIP: "10.0.0.5", UpstreamPort: 2019}},
		{"node public ip", streamDestination{BackendIP: "203.0.113.7", UpstreamPort: 8080}},
		{"node wg ip", streamDestination{BackendIP: "10.66.0.5", UpstreamPort: 8080}},
		{"loopback", streamDestination{BackendIP: "127.0.0.1", UpstreamPort: 8080}},
		{"unsafe extra upstream", streamDestination{BackendIP: "10.0.0.5", UpstreamPort: 8080,
			Upstreams: []upstreamEntry{{Address: "203.0.113.7:8080", Weight: 1}}}},
	}
	for _, tc := range cases {
		err := saveStreamUpdate(context.Background(), db, logger, 1, testStreamUpdate(tc.dest))
		if err == nil {
			t.Errorf("%s: expected the edit to be rejected", tc.name)
		}
		q, reason := quarantineState(t, db, 1)
		if !q {
			t.Fatalf("%s: quarantine was lifted without a safe destination", tc.name)
		}
		if reason == "" {
			t.Errorf("%s: reason must stay retrievable for display", tc.name)
		}
	}
}

// Re-check re-runs the real screen: it clears only when the stored destination
// now passes, and refreshes the reason when it does not.
func TestRecheckStreamQuarantine(t *testing.T) {
	db := quarantineTestDB(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	cleared, reason, err := recheckStreamQuarantine(ctx, db, logger, 1)
	if err != nil {
		t.Fatalf("recheck: %v", err)
	}
	if cleared {
		t.Fatal("re-check cleared a still-unsafe destination")
	}
	if reason == "" {
		t.Error("re-check must record why the row stays quarantined")
	}
	if q, stored := quarantineState(t, db, 1); !q || stored != reason {
		t.Errorf("fresh reason not persisted: quarantined=%v stored=%q", q, stored)
	}

	// The destination becomes safe without the row changing (node decommissioned).
	if _, err := db.Exec("DELETE FROM caddy_nodes WHERE id = 1"); err != nil {
		t.Fatalf("delete node: %v", err)
	}
	if _, err := db.Exec("UPDATE stream_routes SET upstream_port = 8080 WHERE id = 1"); err != nil {
		t.Fatalf("fix port: %v", err)
	}
	cleared, _, err = recheckStreamQuarantine(ctx, db, logger, 1)
	if err != nil {
		t.Fatalf("recheck after fix: %v", err)
	}
	if !cleared {
		t.Fatal("re-check did not clear a now-safe destination")
	}
	if q, _ := quarantineState(t, db, 1); q {
		t.Error("quarantine flag still set after a passing re-check")
	}
}

func TestStreamRecheckHostMatchers(t *testing.T) {
	db := quarantineTestDB(t)
	packageExec(t, db, "UPDATE stream_routes SET upstream_port=8080, match_mode='sni', match_values='bad host'")
	if cleared, reason, err := recheckStreamQuarantine(t.Context(), db, nil, 1); err != nil || cleared || reason == "" {
		t.Fatalf("invalid matcher: cleared=%v reason=%q err=%v", cleared, reason, err)
	}
	packageExec(t, db, "UPDATE stream_routes SET match_values='DB.example,db.example'")
	if cleared, reason, err := recheckStreamQuarantine(t.Context(), db, nil, 1); err != nil || !cleared {
		t.Fatalf("equivalent matchers: cleared=%v reason=%q err=%v", cleared, reason, err)
	}
}

func TestStreamRecheckPreservesConcurrentEdit(t *testing.T) {
	db := mtlsTLSEditDB(t)
	packageExec(t, db, `INSERT INTO stream_routes (id,service_id,caddy_node_id,protocol,listen_port,upstream_port,match_mode,match_values,quarantined_at)
		VALUES (5,1,1,'tcp',15000,10001,'http_host','bad host',CURRENT_TIMESTAMP)`)
	edited := false
	setMTLSSQLHook(t, func(exec func(string) error, q string) error {
		if !edited && strings.Contains(q, "UPDATE stream_routes") {
			edited = true
			return exec(`UPDATE stream_routes SET match_values='app.example', quarantined_at=NULL, revision=revision+1 WHERE id=5`)
		}
		return nil
	})
	if cleared, _, err := recheckStreamQuarantine(t.Context(), db, nil, 5); !edited || cleared || err == nil {
		t.Fatalf("edited=%v cleared=%v err=%v", edited, cleared, err)
	}
	if parked, _ := quarantineState(t, db, 5); parked {
		t.Fatal("stale recheck replaced the edit")
	}
	if cleared, reason, err := recheckStreamQuarantine(t.Context(), db, nil, 5); err != nil || !cleared {
		t.Fatalf("retry: cleared=%v reason=%q err=%v", cleared, reason, err)
	}
}

func TestOperatorStreamSaveAndRecheck(t *testing.T) {
	db := quarantineTestDB(t)
	ctx := context.Background()
	for _, q := range []string{
		`INSERT INTO users VALUES (9,'super_admin',NULL,0)`,
		`INSERT INTO clients VALUES (1,9,NULL)`,
		`INSERT INTO customer_wg_peer VALUES (1,2,'100.96.0.3')`,
		`UPDATE stream_routes SET backend_ip_override='100.96.0.3', upstream_port=8080`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if ok, reason, err := recheckStreamQuarantine(ctx, db, slog.Default(), 1); err != nil || !ok {
		t.Fatalf("operator recheck: %q %v", reason, err)
	}
	u := testStreamUpdate(streamDestination{BackendIP: "100.96.0.3", UpstreamPort: 8080})
	u.Revision = 1
	if err := saveStreamUpdate(ctx, db, slog.Default(), 1, u); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE clients SET reseller_id=7"); err != nil {
		t.Fatal(err)
	}
	u.Revision++
	if err := saveStreamUpdate(ctx, db, slog.Default(), 1, u); err == nil || !strings.Contains(err.Error(), "tunnel") {
		t.Fatalf("reseller-confined edit: %v", err)
	}
}

func TestStreamWritesRejectChangedService(t *testing.T) {
	db := mtlsTLSEditDB(t)
	packageExec(t, db, `INSERT INTO stream_routes (id,service_id,caddy_node_id,protocol,listen_port,upstream_port,quarantined_at)
		VALUES (5,1,1,'tcp',15000,10001,CURRENT_TIMESTAMP)`)
	u := testStreamUpdate(streamDestination{BackendIP: "10.9.9.9", UpstreamPort: 10001})
	u.ServiceBackendIP, u.ListenPort = "10.9.9.9", 15000
	packageExec(t, db, "UPDATE services SET backend_ip='10.1.1.1' WHERE id=1")
	if err := saveStreamUpdate(t.Context(), db, slog.Default(), 5, u); err == nil || !strings.Contains(err.Error(), "stream changed") {
		t.Fatalf("stale save: %v", err)
	}
	setMTLSSQLHook(t, func(exec func(string) error, q string) error {
		if strings.Contains(q, "UPDATE stream_routes") {
			return exec("UPDATE services SET backend_ip='10.2.2.2' WHERE id=1")
		}
		return nil
	})
	if ok, _, err := recheckStreamQuarantine(t.Context(), db, slog.Default(), 5); ok || err == nil {
		t.Fatalf("stale recheck: %v", err)
	}
	if parked, _ := quarantineState(t, db, 5); !parked {
		t.Fatal("stale write released quarantine")
	}
}
