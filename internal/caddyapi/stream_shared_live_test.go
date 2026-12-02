//go:build integration

// Live check of RDP on a shared HTTP port against a real Caddy node image
// running the config BuildNodeConfig generates. Driven by
// scripts/test-rdp-shared-port.sh, which starts the container and exports:
//
//	HPG_TEST_SHARED_ADMIN     Caddy admin URL (container :2019)
//	HPG_TEST_SHARED_HTTP      host:port published for container :80
//	HPG_TEST_SHARED_HTTPS     host:port published for container :443
//	HPG_TEST_SHARED_UPSTREAM  name the container uses to reach this process
package caddyapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

const liveHost = "site.example.com"

// x224CR builds a TPKT + X.224 Connection Request with an RDP_NEG_REQ and an
// optional routing cookie, as an RDP client sends it before anything else.
func x224CR(cookie string) []byte {
	payload := append([]byte(cookie), 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00)
	li := 6 + len(payload)
	total := 4 + 1 + li
	return append([]byte{0x03, 0x00, byte(total >> 8), byte(total), byte(li), 0xe0, 0, 0, 0, 0, 0}, payload...)
}

func TestX224Fixture(t *testing.T) {
	want := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00}
	if got := x224CR(""); !bytes.Equal(got, want) {
		t.Fatalf("x224CR = % x", got)
	}
}

func liveEnv(t *testing.T) (admin, httpAddr, httpsAddr, upstream string) {
	t.Helper()
	admin = os.Getenv("HPG_TEST_SHARED_ADMIN")
	httpAddr = os.Getenv("HPG_TEST_SHARED_HTTP")
	httpsAddr = os.Getenv("HPG_TEST_SHARED_HTTPS")
	upstream = os.Getenv("HPG_TEST_SHARED_UPSTREAM")
	if admin == "" || httpAddr == "" || httpsAddr == "" || upstream == "" {
		t.Skip("run via scripts/test-rdp-shared-port.sh")
	}
	return
}

func liveLoad(admin string, cfg map[string]any) (int, string, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return 0, "", err
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Post(admin+"/load", "application/json", bytes.NewReader(b))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), nil
}

func mustLoad(t *testing.T, admin string, cfg map[string]any) {
	t.Helper()
	code, body, err := liveLoad(admin, cfg)
	if err != nil || code != http.StatusOK {
		t.Fatalf("/load: %d %v %s", code, err, body)
	}
}

func liveGet(t *testing.T, admin, path string) string {
	t.Helper()
	resp, err := http.Get(admin + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func selfSigned(t *testing.T) ManualCertPEM {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: liveHost}, DNSNames: []string{liveHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	return ManualCertPEM{
		CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})),
	}
}

// listenAll binds on every interface so the container can reach it.
func listenAll(t *testing.T) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, ln.Addr().(*net.TCPAddr).Port
}

// probe is what a client observes on the HTTP side; it must not change when
// an RDP route starts sharing the port.
type probe struct {
	HTTPS string
	HTTP  string
}

func observe(t *testing.T, httpAddr, httpsAddr string) probe {
	t.Helper()
	get := func(scheme, addr string) string {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: liveHost, InsecureSkipVerify: true}, //nolint:gosec // self-signed fixture cert
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
			},
			// A custom dialer/TLS config turns HTTP/2 off unless asked for.
			ForceAttemptHTTP2: true,
		}
		defer tr.CloseIdleConnections()
		c := &http.Client{Timeout: 10 * time.Second, Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Get(scheme + "://" + liveHost + "/hello")
		if err != nil {
			return "error: " + err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return fmt.Sprintf("%d %s %s %s", resp.StatusCode, resp.Proto, resp.Header.Get("Location"), b)
	}
	return probe{HTTPS: get("https", httpsAddr), HTTP: get("http", httpAddr)}
}

// rdpRoundTrip sends a Connection Request and returns what the upstream
// echoed back: the bytes the upstream received, PROXY header included.
func rdpRoundTrip(t *testing.T, addr string, cr []byte) (net.Conn, []byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(cr); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 512)
	n, err := io.ReadAtLeast(c, buf, len(cr))
	if err != nil {
		t.Fatalf("rdp via %s: %v (got % x)", addr, err, buf[:n])
	}
	// The PROXY line and the CR may arrive in separate reads.
	if bytes.HasPrefix(buf[:n], []byte("PROXY ")) {
		for !bytes.HasSuffix(buf[:n], cr) && n < len(buf) {
			m, err := c.Read(buf[n:])
			if err != nil {
				break
			}
			n += m
		}
	}
	return c, buf[:n]
}

func TestSharedPortLive(t *testing.T) {
	admin, httpAddr, httpsAddr, upHost := liveEnv(t)

	// Site backend: fixed body so HTTP behaviour can be compared byte for byte.
	webLn, webPort := listenAll(t)
	go func() {
		_ = http.Serve(webLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The client IP the site sees must not change behind the wrapper.
			_, _ = io.WriteString(w, "site-ok "+r.URL.Path+" xff="+r.Header.Get("X-Forwarded-For"))
		}))
	}()
	// RDP upstream: echoes everything, so the client sees exactly what arrived.
	rdpLn, rdpPort := listenAll(t)
	go func() {
		for {
			c, err := rdpLn.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()

	routes := []Route{{ID: "route_1", Hosts: []string{liveHost}, UpstreamIP: upHost, UpstreamPort: webPort}}
	settings := func(streams ...StreamRoute) NodeSettings {
		return NodeSettings{
			ACMEEmail: "ops@example.com", AskURL: "http://127.0.0.1:9/ask",
			Layer4ModuleAvailable: true, StreamRoutes: streams,
			ManualCerts: []ManualCertPEM{selfSigned(t)},
		}
	}
	rdp := func(port int, ppOut string) StreamRoute {
		return StreamRoute{ID: int64(port), Protocol: "tcp", ListenPort: port, MatchMode: "rdp",
			UpstreamIP: upHost, UpstreamPort: rdpPort, ProxyProtoOut: ppOut}
	}

	base := BuildNodeConfig(routes, settings())
	mustLoad(t, admin, base)
	want := observe(t, httpAddr, httpsAddr)
	t.Logf("baseline: %+v", want)
	if !strings.HasPrefix(want.HTTPS, "200 HTTP/2.0 ") {
		t.Fatalf("baseline HTTPS not serving HTTP/2: %s", want.HTTPS)
	}

	shared := BuildNodeConfig(routes, settings(rdp(443, "v1"), rdp(80, "")))
	mustLoad(t, admin, shared)

	t.Run("http_sites_unchanged", func(t *testing.T) {
		if got := observe(t, httpAddr, httpsAddr); got != want {
			t.Fatalf("HTTP behaviour changed\n got %+v\nwant %+v", got, want)
		}
	})

	t.Run("silent_client_then_tls", func(t *testing.T) {
		raw, err := net.DialTimeout("tcp", httpsAddr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		// Silent for a while, but under the matching timeout.
		time.Sleep(2 * time.Second)
		tc := tls.Client(raw, &tls.Config{ServerName: liveHost, InsecureSkipVerify: true}) //nolint:gosec // fixture
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Fatalf("TLS after an idle start: %v", err)
		}
	})

	t.Run("rdp_443_proxy_v1", func(t *testing.T) {
		cr := x224CR("")
		c, got := rdpRoundTrip(t, httpsAddr, cr)
		defer c.Close()
		line, err := bufio.NewReader(bytes.NewReader(got)).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "PROXY TCP") {
			t.Fatalf("no PROXY v1 header first: %q", got)
		}
		if !bytes.Equal(got[len(line):], cr) {
			t.Fatalf("payload after PROXY header: % x", got[len(line):])
		}
	})

	t.Run("rdp_80_cookie_no_proxy", func(t *testing.T) {
		cr := x224CR("Cookie: mstshash=test\r\n")
		c, got := rdpRoundTrip(t, httpAddr, cr)
		defer c.Close()
		if !bytes.Equal(got, cr) {
			t.Fatalf("upstream got % x, want % x", got, cr)
		}
	})

	t.Run("session_survives_reload", func(t *testing.T) {
		cr := x224CR("")
		c, _ := rdpRoundTrip(t, httpAddr, cr)
		defer c.Close()
		// Any route edit is a full /load; use a config that differs.
		mustLoad(t, admin, BuildNodeConfig(routes, settings(rdp(443, ""), rdp(80, ""))))
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("after-reload")); err != nil {
			t.Fatalf("write after reload: %v", err)
		}
		buf := make([]byte, len("after-reload"))
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatalf("open RDP session dropped by /load: %v", err)
		}
		mustLoad(t, admin, shared)
	})

	t.Run("acl_closes_rdp_not_http", func(t *testing.T) {
		denied := rdp(80, "")
		denied.CIDRAllow = []string{"203.0.113.0/24"} // nobody in this test
		mustLoad(t, admin, BuildNodeConfig(routes, settings(rdp(443, "v1"), denied)))
		defer mustLoad(t, admin, shared)
		c, err := net.DialTimeout("tcp", httpAddr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write(x224CR(""))
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, _ := c.Read(make([]byte, 64)); n > 0 {
			t.Fatal("RDP from outside the allow-list reached the upstream")
		}
		if got := observe(t, httpAddr, httpsAddr); got != want {
			t.Fatalf("allow-list on the RDP route affected HTTP: %+v", got)
		}
	})

	t.Run("node_proxy_protocol_combo_loads", func(t *testing.T) {
		s := settings(rdp(443, "v1"))
		s.ProxyProtocolIn, s.ProxyProtocolAllow = true, "10.1.0.0/16"
		mustLoad(t, admin, BuildNodeConfig(routes, s))
		mustLoad(t, admin, shared)
	})

	// Behind an L4 balancer the node strips PROXY headers first: the ACL must
	// see the header's client and the port match the header's destination.
	t.Run("behind_balancer_proxy_header", func(t *testing.T) {
		r := rdp(443, "v1")
		r.CIDRAllow = []string{"198.51.100.0/24"}
		s := settings(r)
		s.ProxyProtocolIn, s.ProxyProtocolAllow = true, "0.0.0.0/0"
		mustLoad(t, admin, BuildNodeConfig(routes, s))
		defer mustLoad(t, admin, shared)
		send := func(src string, dstPort int) []byte {
			c, err := net.DialTimeout("tcp", httpsAddr, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_, _ = fmt.Fprintf(c, "PROXY TCP4 %s 192.0.2.1 40000 %d\r\n", src, dstPort)
			_, _ = c.Write(x224CR(""))
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			b, _ := io.ReadAll(io.LimitReader(c, 256))
			return b
		}
		if got := send("198.51.100.7", 443); !bytes.HasPrefix(got, []byte("PROXY TCP4 198.51.100.7 ")) {
			t.Fatalf("allowed client via balancer: %q", got)
		}
		if got := send("203.0.113.9", 443); len(got) != 0 {
			t.Fatalf("client outside the allow-list reached the upstream: %q", got)
		}
		if got := send("198.51.100.7", 80); bytes.Contains(got, x224CR("")) {
			t.Fatal("route for 443 matched a connection the balancer sent for 80")
		}
	})

	// Several RDP streams on one port, told apart by the login (mstshash).
	t.Run("login_prefix_routing", func(t *testing.T) {
		tagged := func(tag string) int {
			ln, port := listenAll(t)
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func() { defer c.Close(); _, _ = io.WriteString(c, tag); _, _ = io.Copy(io.Discard, c) }()
				}
			}()
			return port
		}
		stream := func(id int64, port int, prefixes ...string) StreamRoute {
			return StreamRoute{ID: id, Protocol: "tcp", ListenPort: 443, MatchMode: "rdp",
				UpstreamIP: upHost, UpstreamPort: port, MatchValues: prefixes}
		}
		a, b, def := tagged("A"), tagged("B"), tagged("D")
		which := func(chunks ...[]byte) string {
			c, err := net.DialTimeout("tcp", httpsAddr, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			for i, ch := range chunks {
				if i > 0 {
					time.Sleep(200 * time.Millisecond)
				}
				_, _ = c.Write(ch)
			}
			_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
			buf := make([]byte, 1)
			if n, _ := c.Read(buf); n == 1 {
				return string(buf)
			}
			return "closed"
		}
		cookie := func(login string) []byte { return x224CR("Cookie: mstshash=" + login + "\r\n") }

		mustLoad(t, admin, BuildNodeConfig(routes, settings(stream(1, a, "ww"), stream(2, b, "tv", "kiosk"), stream(3, def))))
		defer mustLoad(t, admin, shared)
		for login, want := range map[string]string{"wwjan": "A", "WWADMIN": "A", "tv01": "B", "kiosk7": "B", "jan": "D"} {
			if got := which(cookie(login)); got != want {
				t.Errorf("login %q went to %s, want %s", login, got, want)
			}
		}
		if got := which(x224CR("")); got != "D" {
			t.Errorf("no cookie went to %s, want the default", got)
		}
		full := cookie("wwsplit")
		if got := which(full[:11], full[11:]); got != "A" {
			t.Errorf("CR split across two writes went to %s, want A", got)
		}
		if got := observe(t, httpAddr, httpsAddr); got != want {
			t.Fatalf("HTTP changed with login routing: %+v", got)
		}

		// Without a default stream an unknown login is not proxied anywhere.
		mustLoad(t, admin, BuildNodeConfig(routes, settings(stream(1, a, "ww"))))
		if got := which(cookie("jan")); got == "A" || got == "D" {
			t.Errorf("unknown login proxied to %s with no default stream", got)
		}
	})

	t.Run("failed_load_keeps_running_config", func(t *testing.T) {
		before := liveGet(t, admin, "/config/")
		bad := BuildNodeConfig(routes, settings(rdp(443, "v1"), rdp(80, "")))
		lw := bad["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["srv0"].(map[string]any)["listener_wrappers"].([]any)
		lw[0].(map[string]any)["routes"].([]any)[0].(map[string]any)["match"] = []any{map[string]any{"no_such_matcher": map[string]any{}}}
		code, _, err := liveLoad(admin, bad)
		if err != nil {
			t.Fatal(err)
		}
		if code == http.StatusOK {
			t.Fatal("broken layer4 config was accepted")
		}
		if after := liveGet(t, admin, "/config/"); after != before {
			t.Fatal("running config changed after a rejected /load")
		}
		if got := observe(t, httpAddr, httpsAddr); got != want {
			t.Fatalf("sites broken after rejected /load: %+v", got)
		}
	})

	t.Run("http3_off_both_configs", func(t *testing.T) {
		for _, cfg := range []map[string]any{base, shared} {
			p := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["srv0"].(map[string]any)["protocols"]
			if fmt.Sprint(p) != "[h1 h2]" {
				t.Fatalf("protocols = %v", p)
			}
		}
	})
}
