package routes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// httptest's TLS cert covers example.com and 127.0.0.1, valid until 2084.
func newTLSNode(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	return srv
}

func TestProbeCert(t *testing.T) {
	srv := newTLSNode(t)
	addr := srv.Listener.Addr().String()
	ctx := context.Background()
	now := time.Now()

	if obs := probeCert(ctx, addr, "example.com", now); obs.err != nil || obs.leaf == nil {
		t.Fatalf("valid cert: err=%v leaf=%v", obs.err, obs.leaf != nil)
	} else if fp := CertFingerprint(obs.leaf); fp != CertFingerprint(srv.Certificate()) || len(fp) != 64 {
		t.Fatalf("fingerprint %q is not the served leaf's SHA-256", fp)
	}
	// Wrong name is soft (it fails only after CertFailAfter): a node serving
	// some other cert for a moment must not fail a fresh route.
	if obs := probeCert(ctx, addr, "other.test", now); obs.err == nil || obs.hard || obs.leaf == nil || obs.reason != ReasonWrongName {
		t.Fatalf("wrong host must be a soft error with the leaf kept: %+v", obs)
	}
	if obs := probeCert(ctx, addr, "example.com", srv.Certificate().NotAfter.Add(time.Hour)); obs.err == nil || !obs.hard || obs.reason != ReasonExpired {
		t.Fatalf("expired cert must be a hard error: %+v", obs)
	}

	// Refused connection: soft error, no leaf.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	_ = l.Close()
	if obs := probeCert(ctx, dead, "example.com", now); obs.err == nil || obs.hard || obs.leaf != nil || !obs.unreachable || obs.reason != ReasonUnreachable {
		t.Fatalf("refused: %+v", obs)
	}

	// Handshake that never completes (issuance in flight): soft, not hard.
	hang, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { _ = hang.Close() })
	go func() {
		for {
			c, err := hang.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if obs := probeCert(short, hang.Addr().String(), "example.com", now); obs.err == nil || obs.hard || obs.unreachable || obs.reason != ReasonTimeout {
		t.Fatalf("timeout must be soft: %+v", obs)
	}
}

func TestCertStatus(t *testing.T) {
	now := time.Now()
	ok := certObservation{leaf: newTLSNode(t).Certificate()}
	soft := certObservation{err: errors.New("handshake timeout")}
	hard := certObservation{err: errors.New("wrong host"), hard: true}
	down := certObservation{err: errors.New("connection refused"), unreachable: true}
	cases := []struct {
		name    string
		obs     certObservation
		since   time.Time
		want    string
		keepsPS bool
	}{
		{"issued clears pending clock", ok, now.Add(-time.Hour), CertIssued, false},
		{"first soft failure starts pending", soft, time.Time{}, CertPending, true},
		{"soft inside threshold stays pending", soft, now.Add(-CertFailAfter + time.Minute), CertPending, true},
		{"soft past threshold fails", soft, now.Add(-CertFailAfter), CertFailed, true},
		{"hard fails immediately", hard, time.Time{}, CertFailed, true},
		{"unreachable never fails", down, now.Add(-24 * time.Hour), CertPending, true},
		{"unreachable does not start the clock", down, time.Time{}, CertPending, false},
	}
	for _, c := range cases {
		got, ps := certStatus(c.obs, c.since, now)
		if got != c.want || ps.IsZero() == c.keepsPS {
			t.Errorf("%s: got %s pendingSince=%v", c.name, got, ps)
		}
	}
}

func TestCertNextCheck(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		status string
		fails  int
		want   time.Duration
	}{
		{CertIssued, 0, 6 * time.Hour},
		{CertPending, 1, 20 * time.Minute},
		{CertPending, 2, 40 * time.Minute},
		{CertFailed, 4, 160 * time.Minute},
		{CertFailed, 5, 320 * time.Minute},
		{CertFailed, 6, 6 * time.Hour},
		{CertFailed, 50, 6 * time.Hour},
	} {
		if got := certNextCheck(c.status, c.fails, now).Sub(now); got != c.want {
			t.Errorf("%s/%d: next in %v, want %v", c.status, c.fails, got, c.want)
		}
	}
}

// Link-local (cloud metadata) and unspecified targets are refused before
// any packet leaves; loopback stays allowed (single-node installs).
func TestProbeDialerRefusesLinkLocal(t *testing.T) {
	for _, a := range []string{"169.254.169.254:443", "[fe80::1]:443", "0.0.0.0:443", "224.0.0.1:443"} {
		obs := probeCert(context.Background(), a, "example.com", time.Now())
		if obs.err == nil || !strings.Contains(obs.err.Error(), "refusing to probe") {
			t.Errorf("%s: %v", a, obs.err)
		}
	}
}

func TestCertProbeAddr(t *testing.T) {
	cases := map[[4]string]string{
		{"http://10.66.0.3:2021", "10.66.0.9", "203.0.113.1", "n.example"}: "10.66.0.3:443",
		{"http://caddy:2019", "", "", ""}:                                  "caddy:443",
		{"unix:///sockets/caddy-admin.sock", "", "203.0.113.1", ""}:        "203.0.113.1:443",
		{"unix:///s.sock", "10.66.0.9", "203.0.113.1", ""}:                 "10.66.0.9:443",
		{"unix:///s.sock", "", "", "n.example"}:                            "n.example:443",
		{"unix:///s.sock", "", "", ""}:                                     "",
		{"http://[fd00::3]:2019", "", "", ""}:                              "[fd00::3]:443",
	}
	for in, want := range cases {
		if got := certProbeAddr(in[0], in[1], in[2], in[3]); got != want {
			t.Errorf("certProbeAddr%v = %q, want %q", in, got, want)
		}
	}
}

// End to end on a real schema: the sweep probes the node address taken from
// caddy_nodes and stores the observation per route. SQLite always; MariaDB
// when TEST_DB_DSN is set (store.Upsert and the date helpers differ per driver).
func TestProbeCerts_StoresObservation(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		db := newPushTestDB(t)
		for _, s := range []string{
			`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'a@b.c', 'x', 'client')`,
			`INSERT INTO clients (id, user_id, display_name) VALUES (1, 1, 'acme')`,
			`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'single')`,
			`INSERT INTO plans (id, name, node_group_id, max_domains, ssl_enabled, websocket_enabled) VALUES (1, 'basic', 1, 0, 1, 1)`,
			`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
			   VALUES (1, 1, 'svc', '10.9.9.9', 10000, 20000, 1, 1)`,
		} {
			if _, err := db.Exec(s); err != nil {
				t.Fatalf("seed: %v", err)
			}
		}
		checkProbeCerts(t, db, 1)
	})
	t.Run("mysql", func(t *testing.T) {
		db := openTestDB(t)
		db.SetMaxOpenConns(1) // FOREIGN_KEY_CHECKS is per connection
		t.Cleanup(func() { _ = db.Close() })
		if _, err := db.Exec("SET FOREIGN_KEY_CHECKS=0"); err != nil {
			t.Fatal(err)
		}
		res, err := db.Exec(`INSERT INTO services (client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
			VALUES (9999, 'certprobe-test', '10.9.9.9', 1, 65535, 9999, 9999)`)
		if err != nil {
			t.Fatal(err)
		}
		svcID, _ := res.LastInsertId()
		t.Cleanup(func() { _, _ = db.Exec("DELETE FROM services WHERE id = ?", svcID) })
		checkProbeCerts(t, db, svcID)
	})
}

func checkProbeCerts(t *testing.T, db *sql.DB, serviceID int64) {
	t.Helper()
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	good, wrong, plain := "ok-"+tag+".example.test", "wrong-"+tag+".example.test", "plain-"+tag+".example.test"
	addr, leaf := startTLSNode(t, good)
	host, port, _ := net.SplitHostPort(addr)
	prev, prevOrders := certProbePort, certProbeOrdersPerSweep
	certProbePort = port
	certProbeOrdersPerSweep = 100 // this test probes several unissued routes per sweep
	t.Cleanup(func() { certProbePort, certProbeOrdersPerSweep = prev, prevOrders })

	res, err := db.Exec(`INSERT INTO caddy_nodes (name, api_url, public_hostname, node_group_id, max_routes, current_routes, is_enabled, health_status, approved_at)
		VALUES (?, ?, 'edge.example', 1, 10, 3, 1, 'healthy', CURRENT_TIMESTAMP)`, "certprobe-"+tag, "http://"+host+":2019")
	if err != nil {
		t.Fatal(err)
	}
	nodeID, _ := res.LastInsertId()
	ids := map[string]int64{}
	for _, d := range []string{good, wrong, plain} {
		ssl := 1
		if d == plain {
			ssl = 0
		}
		res, err := db.Exec(`INSERT INTO routes (service_id, caddy_node_id, domain, upstream_port, upstream_scheme, kind, ssl_enabled, status, domain_verified)
			VALUES (?, ?, ?, 10001, 'http', 'proxy', ?, 'active', 1)`, serviceID, nodeID, d, ssl)
		if err != nil {
			t.Fatal(err)
		}
		ids[d], _ = res.LastInsertId()
	}
	t.Cleanup(func() {
		for _, id := range ids {
			_, _ = db.Exec("DELETE FROM route_certs WHERE route_id = ?", id)
			_, _ = db.Exec("DELETE FROM routes WHERE id = ?", id)
		}
		_, _ = db.Exec("DELETE FROM caddy_nodes WHERE id = ?", nodeID)
	})

	// Bounded so stray rows in a shared CI database cannot stall the test.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.ProbeCerts(ctx)

	var status, fp string
	var notAfter time.Time
	if err := db.QueryRow("SELECT status, fingerprint, not_after FROM route_certs WHERE route_id = ?", ids[good]).
		Scan(&status, &fp, &notAfter); err != nil {
		t.Fatal(err)
	}
	if status != CertIssued || fp != CertFingerprint(leaf) || !notAfter.Equal(leaf.NotAfter.UTC()) {
		t.Fatalf("good: %s %s %v (want %v)", status, fp, notAfter, leaf.NotAfter.UTC())
	}
	// Wrong name: pending (soft) on first sight, generic reason, detail kept.
	var lastErr, reason string
	var fails int
	if err := db.QueryRow("SELECT status, reason, last_error, fail_count FROM route_certs WHERE route_id = ?", ids[wrong]).
		Scan(&status, &reason, &lastErr, &fails); err != nil {
		t.Fatal(err)
	}
	if status != CertPending || reason != ReasonWrongName || !strings.Contains(lastErr, "does not cover") || fails != 1 {
		t.Fatalf("wrong host: %s %q %q %d", status, reason, lastErr, fails)
	}
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM route_certs WHERE route_id = ?", ids[plain]).Scan(&n)
	if n != 0 {
		t.Fatal("non-SSL route was probed")
	}

	sweep := func() {
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s.ProbeCerts(c)
	}
	errOf := func(id int64) string {
		var e sql.NullString
		_ = db.QueryRow("SELECT last_error FROM route_certs WHERE route_id = ?", id).Scan(&e)
		return e.String
	}

	// Not due yet: the next sweep leaves both rows alone.
	if _, err := db.Exec("UPDATE route_certs SET last_error = 'sentinel' WHERE route_id IN (?, ?)", ids[good], ids[wrong]); err != nil {
		t.Fatal(err)
	}
	sweep()
	if errOf(ids[wrong]) != "sentinel" || errOf(ids[good]) != "sentinel" {
		t.Fatal("route re-probed before its recheck time")
	}

	// A row recorded for another node (route moved) is stale: due at once,
	// and the re-probe starts from scratch.
	if _, err := db.Exec("UPDATE route_certs SET node_id = node_id + 1000, status = 'failed', fail_count = 9 WHERE route_id = ?", ids[good]); err != nil {
		t.Fatal(err)
	}
	sweep()
	var node int64
	var staleErr sql.NullString
	if err := db.QueryRow(`SELECT status, node_id, fail_count, last_error FROM route_certs
		WHERE route_id = ? AND node_id = ?`, ids[good], nodeID).
		Scan(&status, &node, &fails, &staleErr); err != nil {
		t.Fatal(err)
	}
	if status != CertIssued || node != nodeID || fails != 0 || staleErr.Valid {
		t.Fatalf("stale row not re-probed: %s node=%d fails=%d", status, node, fails)
	}

	// Due again (backoff elapsed): the miss counter grows.
	if _, err := db.Exec("UPDATE route_certs SET next_check_at = ? WHERE route_id = ?", time.Now().UTC().Add(-time.Minute), ids[wrong]); err != nil {
		t.Fatal(err)
	}
	sweep()
	_ = db.QueryRow("SELECT fail_count FROM route_certs WHERE route_id = ?", ids[wrong]).Scan(&fails)
	if fails != 2 {
		t.Fatalf("fail_count = %d after second miss, want 2", fails)
	}
}

// startTLSNode serves a self-signed cert for host (whole-second NotAfter, so
// it round-trips through DATETIME exactly).
func startTLSNode(t *testing.T, host string) (string, *x509.Certificate) {
	t.Helper()
	return startTLSNodeIssued(t, time.Now().Add(-time.Hour), host)
}

// startTLSNodeIssued serves one self-signed cert for hosts, issued at notBefore.
func startTLSNodeIssued(t *testing.T, notBefore time.Time, hosts ...string) (string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: hosts,
		NotBefore: notBefore.Truncate(time.Second),
		NotAfter:  time.Now().Add(90 * 24 * time.Hour).Truncate(time.Second)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	return l.Addr().String(), leaf
}

// capSeed builds a single-node SQLite fixture whose node serves addr's cert
// and returns a function adding SSL routes for domains, returning their ids.
func capSeed(t *testing.T, addr string) (*sql.DB, int64, func(...string) []int64) {
	t.Helper()
	db := newPushTestDB(t)
	for _, s := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'a@b.c', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (1, 1, 'acme')`,
		`INSERT INTO node_groups (id, name, mode) VALUES (1, 'default', 'single')`,
		`INSERT INTO plans (id, name, node_group_id, max_domains, ssl_enabled, websocket_enabled) VALUES (1, 'basic', 1, 0, 1, 1)`,
		`INSERT INTO services (id, client_id, name, backend_ip, allowed_port_start, allowed_port_end, plan_id, node_group_id)
		   VALUES (1, 1, 'svc', '10.9.9.9', 10000, 20000, 1, 1)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	host, port, _ := net.SplitHostPort(addr)
	prev, prevOrders := certProbePort, certProbeOrdersPerSweep
	certProbePort, certProbeOrdersPerSweep = port, 1
	t.Cleanup(func() { certProbePort, certProbeOrdersPerSweep = prev, prevOrders })
	res, err := db.Exec(`INSERT INTO caddy_nodes (name, api_url, node_group_id, max_routes, current_routes, is_enabled, health_status, approved_at)
		VALUES ('cap', ?, 1, 10, 4, 1, 'healthy', CURRENT_TIMESTAMP)`, "http://"+host+":2019")
	if err != nil {
		t.Fatal(err)
	}
	nodeID, _ := res.LastInsertId()
	add := func(domains ...string) []int64 {
		var ids []int64
		for _, d := range domains {
			res, err := db.Exec(`INSERT INTO routes (service_id, caddy_node_id, domain, upstream_port, upstream_scheme, kind, ssl_enabled, status, domain_verified)
				VALUES (1, ?, ?, 10001, 'http', 'proxy', 1, 'active', 1)`, nodeID, d)
			if err != nil {
				t.Fatal(err)
			}
			id, _ := res.LastInsertId()
			ids = append(ids, id)
		}
		return ids
	}
	return db, nodeID, add
}

// capServices keeps one Service per test DB so consecutive sweeps share the
// sweep counter (which pass goes first alternates per sweep).
var capServices sync.Map

func capSweep(t *testing.T, db *sql.DB) {
	t.Helper()
	v, _ := capServices.LoadOrStore(db, &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	v.(*Service).ProbeCerts(ctx)
}

func capProbed(db *sql.DB, id int64) bool {
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM route_certs WHERE route_id = ? AND checked_at IS NOT NULL", id).Scan(&n)
	return n == 1
}

func TestProbeCertsChecksEachServingNodeWithinTheSweepBudget(t *testing.T) {
	const domain = "fanout.example.test"
	addr, leaf := startTLSNode(t, domain)
	db, primary, add := capSeed(t, addr)
	route := add(domain)[0]
	res, err := db.Exec(`INSERT INTO caddy_nodes (name, api_url, node_group_id, health_status, approved_at)
		SELECT 'peer', api_url, node_group_id, 'healthy', CURRENT_TIMESTAMP FROM caddy_nodes WHERE id = ?`, primary)
	if err != nil {
		t.Fatal(err)
	}
	peer, _ := res.LastInsertId()
	if _, err := db.Exec(`INSERT INTO route_node_assignments (route_id, node_id) VALUES (?, ?), (?, ?)`,
		route, primary, route, peer); err != nil {
		t.Fatal(err)
	}

	for sweep, want := range []int{1, 2, 2} {
		capSweep(t, db)
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM route_certs
			WHERE route_id = ? AND status = 'issued' AND fingerprint = ?`,
			route, CertFingerprint(leaf)).Scan(&count); err != nil || count != want {
			t.Fatalf("sweep %d: stored %d issued observations, want %d (err %v)", sweep+1, count, want, err)
		}
	}
}

// Routes that already serve a cert issued long ago (e.g. on upgrade, when
// route_certs is empty) start no order: one sweep checks all of them.
func TestProbeCerts_ExistingCertsAreFree(t *testing.T) {
	names := []string{"a.example.test", "b.example.test", "c.example.test", "d.example.test"}
	addr, _ := startTLSNodeIssued(t, time.Now().Add(-30*24*time.Hour), names...)
	db, _, add := capSeed(t, addr)
	ids := add(names...)
	capSweep(t, db)
	for i, id := range ids {
		if !capProbed(db, id) {
			t.Fatalf("%s not checked in the first sweep", names[i])
		}
	}
}

// A route without a valid cert may start an order: it uses the budget and
// ends the pass. The newest route goes first; issued rechecks are not held back.
func TestProbeCerts_CapsOrderingProbes(t *testing.T) {
	addr, leaf := startTLSNodeIssued(t, time.Now().Add(-30*24*time.Hour), "issued.example.test")
	db, nodeID, add := capSeed(t, addr)
	ids := add("issued.example.test", "new1.example.test", "new2.example.test", "new3.example.test")
	if _, err := db.Exec(`INSERT INTO route_certs (route_id, domain, node_id, status, fingerprint, next_check_at) VALUES (?, 'issued.example.test', ?, 'issued', ?, ?)`,
		ids[0], nodeID, CertFingerprint(leaf), time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Sweep 1 starts with new routes (newest first) and spends the budget on
	// new3; sweep 2 starts with rechecks (free: same cert), then new2.
	capSweep(t, db)
	if !capProbed(db, ids[3]) || capProbed(db, ids[1]) || capProbed(db, ids[2]) {
		t.Fatalf("sweep 1: want only the newest unissued route checked; got new1=%v new2=%v new3=%v",
			capProbed(db, ids[1]), capProbed(db, ids[2]), capProbed(db, ids[3]))
	}
	capSweep(t, db)
	if !capProbed(db, ids[0]) {
		t.Fatal("due recheck of an issued route was held back")
	}
	if !capProbed(db, ids[2]) || capProbed(db, ids[1]) {
		t.Fatalf("sweep 2: want new2 next and new1 still waiting; got new1=%v new2=%v",
			capProbed(db, ids[1]), capProbed(db, ids[2]))
	}
}

func TestMayHaveOrdered(t *testing.T) {
	now := time.Now()
	old := &x509.Certificate{NotBefore: now.Add(-48 * time.Hour)}
	fresh := &x509.Certificate{NotBefore: now.Add(-time.Minute)}
	for _, c := range []struct {
		name string
		obs  certObservation
		want bool
	}{
		{"unreachable", certObservation{unreachable: true, err: errors.New("x")}, false},
		{"valid old cert", certObservation{leaf: old}, false},
		{"valid fresh cert", certObservation{leaf: fresh}, true},
		{"wrong name", certObservation{leaf: old, err: errors.New("x"), reason: ReasonWrongName}, true},
		{"timeout", certObservation{err: errors.New("x"), reason: ReasonTimeout}, true},
	} {
		if got := mayHaveOrdered(c.obs, now); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// A route that keeps failing must not spend the order budget ahead of an
// older, never-checked route: fewest misses go first.
func TestProbeCerts_FailingRoutesGoLast(t *testing.T) {
	addr, _ := startTLSNodeIssued(t, time.Now().Add(-30*24*time.Hour), "old.example.test")
	db, nodeID, add := capSeed(t, addr)
	ids := add("old.example.test", "broken.example.test")
	if _, err := db.Exec(`INSERT INTO route_certs (route_id, domain, node_id, status, fail_count, next_check_at) VALUES (?, 'broken.example.test', ?, 'failed', 7, ?)`,
		ids[1], nodeID, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	capSweep(t, db)
	if !capProbed(db, ids[0]) {
		t.Fatal("never-checked route starved behind a failing one")
	}
}

// Rechecks of issued routes whose node still serves the stored cert start no
// order: all of them complete in one sweep.
func TestProbeCerts_UnchangedRechecksAreFree(t *testing.T) {
	names := []string{"r1.example.test", "r2.example.test", "r3.example.test"}
	addr, leaf := startTLSNodeIssued(t, time.Now().Add(-time.Hour), names...)
	db, nodeID, add := capSeed(t, addr)
	ids := add(names...)
	for i, id := range ids {
		if _, err := db.Exec(`INSERT INTO route_certs (route_id, domain, node_id, status, fingerprint, next_check_at) VALUES (?, ?, ?, 'issued', ?, ?)`,
			id, names[i], nodeID, CertFingerprint(leaf), time.Now().UTC().Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	capSweep(t, db)
	for i, id := range ids {
		var checked sql.NullTime
		_ = db.QueryRow("SELECT checked_at FROM route_certs WHERE route_id = ?", id).Scan(&checked)
		if !checked.Valid {
			t.Fatalf("%s: unchanged recheck held back", names[i])
		}
	}
}

// Issued routes whose node now serves a different cert (or none) may have
// made Caddy order one: they are charged, so the sweep stops at the cap.
func TestProbeCerts_ChangedRechecksAreCapped(t *testing.T) {
	names := []string{"c1.example.test", "c2.example.test", "c3.example.test"}
	addr, _ := startTLSNodeIssued(t, time.Now().Add(-time.Hour), names...)
	db, nodeID, add := capSeed(t, addr)
	ids := add(names...)
	for i, id := range ids {
		if _, err := db.Exec(`INSERT INTO route_certs (route_id, domain, node_id, status, fingerprint, next_check_at) VALUES (?, ?, ?, 'issued', ?, ?)`,
			id, names[i], nodeID, strings.Repeat("0", 64), time.Now().UTC().Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	capSweep(t, db)
	var checked int
	_ = db.QueryRow("SELECT COUNT(*) FROM route_certs WHERE checked_at IS NOT NULL").Scan(&checked)
	if checked != 1 {
		t.Fatalf("checked %d changed rechecks in one sweep, want 1 (the cap)", checked)
	}
}

func TestRecheckMayHaveOrdered(t *testing.T) {
	leaf := &x509.Certificate{Raw: []byte("leaf")}
	same := sql.NullString{String: CertFingerprint(leaf), Valid: true}
	other := sql.NullString{String: strings.Repeat("0", 64), Valid: true}
	for _, c := range []struct {
		name   string
		obs    certObservation
		stored sql.NullString
		want   bool
	}{
		{"unreachable", certObservation{unreachable: true, err: errors.New("x")}, same, false},
		{"same cert", certObservation{leaf: leaf}, same, false},
		{"different cert", certObservation{leaf: leaf}, other, true},
		{"no stored fingerprint", certObservation{leaf: leaf}, sql.NullString{}, true},
		{"handshake error", certObservation{err: errors.New("x"), reason: ReasonTimeout}, same, true},
	} {
		if got := recheckMayHaveOrdered(c.obs, c.stored); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// A node whose issued routes keep spending the budget (it lost its certs)
// must not hold a new route at pending: within two sweeps it is checked.
func TestProbeCerts_RechecksDoNotStarveNewRoutes(t *testing.T) {
	names := []string{"lost1.example.test", "lost2.example.test", "lost3.example.test", "fresh.example.test"}
	addr, _ := startTLSNodeIssued(t, time.Now().Add(-time.Hour), names...)
	db, nodeID, add := capSeed(t, addr)
	ids := add(names...)
	for i := 0; i < 3; i++ {
		if _, err := db.Exec(`INSERT INTO route_certs (route_id, domain, node_id, status, fingerprint, next_check_at) VALUES (?, ?, ?, 'issued', ?, ?)`,
			ids[i], names[i], nodeID, strings.Repeat("0", 64), time.Now().UTC().Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	capSweep(t, db)
	capSweep(t, db)
	if !capProbed(db, ids[3]) {
		t.Fatal("new route starved behind charged rechecks")
	}
}

func TestRenewalOverdue(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	for _, c := range []struct {
		age, left time.Duration
		want      bool
	}{
		{30 * day, 60 * day, false},
		{62 * day, 28 * day, false}, // just inside Caddy's renewal window
		{80 * day, 10 * day, true},
		{40 * day, 5 * day, true}, // 45-day cert
		{20 * time.Hour, 4 * time.Hour, false},
	} {
		if got := renewalOverdue(now.Add(-c.age), now.Add(c.left), now); got != c.want {
			t.Errorf("age %v left %v: got %v", c.age, c.left, got)
		}
	}
}
