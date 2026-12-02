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
	prev := certProbePort
	certProbePort = port
	t.Cleanup(func() { certProbePort = prev })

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
	if err := db.QueryRow("SELECT status, node_id, fail_count FROM route_certs WHERE route_id = ?", ids[good]).
		Scan(&status, &node, &fails); err != nil {
		t.Fatal(err)
	}
	if status != CertIssued || node != nodeID || fails != 0 || errOf(ids[good]) != "" {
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
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour).Truncate(time.Second),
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
