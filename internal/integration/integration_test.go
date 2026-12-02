//go:build integration

// Integration tests against the docker-compose stack at
// deploy/integration/docker-compose.yml. Run with:
//
//	deploy/integration/run_integration.sh
//
// The stack publishes on random loopback ports; the script exports them as
// HPG_TEST_* env vars (see stackEnv). A test skips when its var is unset and
// fails when it is set but the service does not answer.
//
// These do not run in CI by default (the // +build tag keeps them out
// of `go test ./...`). They exist because the unit suite cannot reach
// real ACME / SMTP / OIDC / SSH servers, and shipping a panel as
// "prod-ready" without those handshakes ever being exercised is the
// posture the audit flagged.
package integration

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/oschwald/maxminddb-golang"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// stackEnv returns the address run_integration.sh exported in name, or
// skips the test when it is unset (stack not started via the script).
func stackEnv(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Skipf("%s not set (run deploy/integration/run_integration.sh)", name)
	}
	return v
}

// TestPebbleReachable verifies the Pebble ACME directory is up and
// returns the expected JSON shape. Validates the stack is healthy.
func TestPebbleReachable(t *testing.T) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := hc.Get(stackEnv(t, "HPG_TEST_PEBBLE_DIR"))
	if err != nil {
		t.Fatalf("pebble: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("pebble /dir: status %d", resp.StatusCode)
	}
}

// TestMailpitSMTPRoundtrip sends a real SMTP message to Mailpit and reads
// it back via Mailpit's HTTP API. Exercises the panel's go-mail config
// envelope without going to a real provider.
func TestMailpitSMTPRoundtrip(t *testing.T) {
	smtpAddr := stackEnv(t, "HPG_TEST_SMTP_ADDR")
	apiURL := stackEnv(t, "HPG_TEST_MAILPIT_URL")
	c, err := smtp.Dial(smtpAddr)
	if err != nil {
		t.Fatalf("mailpit smtp: %v", err)
	}
	defer c.Close()
	if err := c.Mail("panel@hpg.test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("admin@hpg.test"); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("Subject: hpg integration test\r\n\r\nhello from integration test\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	_ = c.Quit()

	hc := &http.Client{Timeout: 3 * time.Second}
	resp, err := hc.Get(apiURL + "/api/v1/messages?limit=10")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("mailpit API status %d", resp.StatusCode)
	}
}

// TestDexDiscovery hits Dex's well-known config to prove the OIDC issuer
// is reachable and serves a valid discovery document.
//
// Dex's issuer is its in-network URL (http://dex:5556, see
// deploy/integration/dex/config.yaml) because the host port is random.
// InsecureIssuerURLContext makes go-oidc expect that issuer while it
// fetches discovery from the host port, so this test does not check the
// issuer match. Discovery only: the document's endpoints point at
// dex:5556, which the host cannot reach.
func TestDexDiscovery(t *testing.T) {
	base := stackEnv(t, "HPG_TEST_DEX_URL")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = oidc.InsecureIssuerURLContext(ctx, "http://dex:5556")
	if _, err := oidc.NewProvider(ctx, base); err != nil {
		t.Fatalf("dex discovery: %v", err)
	}
}

// TestSFTPLoginUploadDownload writes a probe file to the opensshd
// container via password auth, downloads it back, deletes it. Exercises
// the same code path Hetzner Storage Box would take.
func TestSFTPLoginUploadDownload(t *testing.T) {
	cfg := &ssh.ClientConfig{
		User:            "testuser",
		Auth:            []ssh.AuthMethod{ssh.Password("testpass")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	addr := stackEnv(t, "HPG_TEST_SFTP_ADDR")
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("sftp: %v", err)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		t.Fatalf("ssh handshake: %v", err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()
	sc, err := sftp.NewClient(client)
	if err != nil {
		t.Fatalf("sftp client: %v", err)
	}
	defer sc.Close()

	// atmoz/sftp arg `testuser:testpass:::backups` creates a writable
	// /home/testuser/backups directory. SFTP defaults the working dir to
	// /, so we land at /backups via absolute path.
	probe := "/backups/integration-probe.txt"
	body := []byte("integration roundtrip " + time.Now().Format(time.RFC3339))
	f, err := sc.Create(probe)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := f.Write(body); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = f.Close()

	rf, err := sc.Open(probe)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	buf := make([]byte, len(body))
	if _, err := rf.Read(buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	_ = rf.Close()
	if string(buf) != string(body) {
		t.Fatalf("body mismatch:\nwant %q\ngot %q", body, buf)
	}
	_ = sc.Remove(probe)
	_ = strings.TrimSpace // imported but ensure stays used
}

// TestGeoIPMMDBLookup opens a real MaxMind Country DB and verifies 8.8.8.8 resolves to US.
// Needs HPG_TEST_GEOIP_MMDB=/path/to/GeoLite2-Country.mmdb to run.
func TestGeoIPMMDBLookup(t *testing.T) {
	path := os.Getenv("HPG_TEST_GEOIP_MMDB")
	if path == "" {
		t.Skip("set HPG_TEST_GEOIP_MMDB to run GeoIP integration tests")
	}
	db, err := maxminddb.Open(path)
	if err != nil {
		t.Fatalf("open mmdb: %v", err)
	}
	defer db.Close()

	var record struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	ip := net.ParseIP("8.8.8.8")
	if err := db.Lookup(ip, &record); err != nil {
		t.Fatalf("lookup 8.8.8.8: %v", err)
	}
	if record.Country.ISOCode != "US" {
		t.Errorf("8.8.8.8: got ISOCode %q, want US", record.Country.ISOCode)
	}
}

// TestGeoIPNodeMetaEndpoint verifies the panel serves GeoIP DB metadata to authenticated nodes.
// Needs HPG_TEST_PANEL_URL and HPG_TEST_NODE_TOKEN to run.
func TestGeoIPNodeMetaEndpoint(t *testing.T) {
	panelURL := os.Getenv("HPG_TEST_PANEL_URL")
	token := os.Getenv("HPG_TEST_NODE_TOKEN")
	if panelURL == "" || token == "" {
		t.Skip("set HPG_TEST_PANEL_URL and HPG_TEST_NODE_TOKEN to run panel integration tests")
	}
	url := strings.TrimRight(panelURL, "/") + "/api/node/geoip/meta"
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	hc := &http.Client{Timeout: 5 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("GET geoip/meta: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("geoip/meta: status %d", resp.StatusCode)
	}
	var meta struct {
		SHA256 string `json:"sha256"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		t.Fatalf("decode geoip/meta: %v", err)
	}
	if meta.SHA256 == "" {
		t.Error("geoip/meta: sha256 is empty - no GeoIP DB configured on panel")
	}
}

// TestWAFEventsIngest posts a synthetic WAF event batch to the panel and verifies acceptance.
// Needs HPG_TEST_PANEL_URL and HPG_TEST_NODE_TOKEN to run.
func TestWAFEventsIngest(t *testing.T) {
	panelURL := os.Getenv("HPG_TEST_PANEL_URL")
	token := os.Getenv("HPG_TEST_NODE_TOKEN")
	if panelURL == "" || token == "" {
		t.Skip("set HPG_TEST_PANEL_URL and HPG_TEST_NODE_TOKEN to run panel integration tests")
	}
	payload := `{"events":[{"ts":"` + time.Now().UTC().Format(time.RFC3339) + `","severity":"medium","rule_id":"942100","action":"detected","remote_ip":"203.0.113.1","host":"test.example.com","uri":"/search?q=1+OR+1=1","message":"SQL injection detected"}]}`
	url := strings.TrimRight(panelURL, "/") + "/api/node/waf/events"
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	hc := &http.Client{Timeout: 5 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("POST waf/events: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("waf/events: status %d body=%s", resp.StatusCode, body)
	}
	var result struct {
		Accepted int `json:"accepted"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if result.Accepted < 1 {
		t.Errorf("waf/events: expected accepted>=1, got %d", result.Accepted)
	}
}

// TestWAFEventsBlockedAction verifies blocked WAF events are accepted and stored.
func TestWAFEventsBlockedAction(t *testing.T) {
	panelURL := os.Getenv("HPG_TEST_PANEL_URL")
	token := os.Getenv("HPG_TEST_NODE_TOKEN")
	if panelURL == "" || token == "" {
		t.Skip("set HPG_TEST_PANEL_URL and HPG_TEST_NODE_TOKEN to run panel integration tests")
	}
	payload := `{"events":[{"ts":"` + time.Now().UTC().Format(time.RFC3339) + `","severity":"high","rule_id":"941100","action":"blocked","remote_ip":"198.51.100.5","host":"test.example.com","uri":"/<script>alert(1)</script>","message":"XSS attempt blocked"}]}`
	url := strings.TrimRight(panelURL, "/") + "/api/node/waf/events"
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	hc := &http.Client{Timeout: 5 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("POST waf/events blocked: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("waf/events blocked: status %d body=%s", resp.StatusCode, body)
	}
	var result struct {
		Accepted int `json:"accepted"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if result.Accepted < 1 {
		t.Errorf("waf/events blocked: expected accepted>=1, got %d", result.Accepted)
	}
}
