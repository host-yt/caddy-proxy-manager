package backup

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

type ftpReplyFixture struct {
	net.Conn
	io.Reader
	closed bool
}

func (c *ftpReplyFixture) Read(p []byte) (int, error) { return c.Reader.Read(p) }

func (c *ftpReplyFixture) Close() error {
	c.closed = true
	return nil
}

func TestFTPControlReplyLimits(t *testing.T) {
	line := " " + strings.Repeat("a", ftpMaxLineBytes-3) + "\r\n"
	// Include interior lines that start with both another code and the
	// opening code, neither of which terminates this response.
	header := "220-Banner\r\n"
	end := "220 Ready\r\n"
	body := "500 Other code\r\n220-Still going\r\n"
	pad := ftpMaxReplyBytes - len(header+end+body) - 7*len(line)
	atLimit := header + body + strings.Repeat(line, 7) + strings.Repeat("x", pad-2) + "\r\n"
	for _, tc := range []struct {
		name, greeting string
		tooLarge       bool
	}{
		{"line at limit", "220 " + strings.Repeat("a", ftpMaxLineBytes-6) + "\r\n", false},
		{"line over limit", "220 " + strings.Repeat("a", ftpMaxLineBytes-5) + "\r\n", true},
		{"reply at limit", atLimit + end, false},
		{"reply over limit", atLimit + "220  Ready\r\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := &ftpReplyFixture{Reader: strings.NewReader(tc.greeting + "200 OK\r\n")}
			ctrl := boundedFTPControl(raw)
			r := textproto.NewReader(bufio.NewReader(ctrl))
			_, _, err := r.ReadResponse(220)
			if tc.tooLarge {
				if !errors.Is(err, errFTPReplyTooLarge) || !raw.closed {
					t.Fatalf("expected size error and closed connection, got %v (closed: %t)", err, raw.closed)
				}
				if _, _, err := r.ReadResponse(200); !errors.Is(err, errFTPReplyTooLarge) {
					t.Fatalf("read after size error: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := r.ReadResponse(200); err != nil {
					t.Fatalf("next reply: %v", err)
				}
			}
		})
	}
}

func TestFTPControlTLS(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"ftp.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	serverCfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	clientCfg := &tls.Config{ServerName: "ftp.test", RootCAs: roots}

	for _, tc := range []struct {
		name, mode, oversizedPhase string
	}{
		{"explicit greeting", "explicit", "greeting"},
		{"explicit AUTH TLS reply", "explicit", "auth"},
		{"explicit encrypted reply", "explicit", "encrypted"},
		{"implicit encrypted reply", "implicit", "encrypted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			deadline := time.Now().Add(5 * time.Second)
			_ = client.SetDeadline(deadline)
			_ = server.SetDeadline(deadline)
			oversized := strings.Repeat("a", ftpMaxLineBytes)
			go func() {
				if tc.mode == "explicit" {
					if tc.oversizedPhase == "greeting" {
						_, _ = fmt.Fprint(server, "220 "+oversized+"\r\n")
						return
					}
					_, _ = fmt.Fprint(server, "220 Ready\r\n")
					if cmd, _ := bufio.NewReader(server).ReadString('\n'); cmd != "AUTH TLS\r\n" {
						_ = server.Close()
						return
					}
					if tc.oversizedPhase == "auth" {
						_, _ = fmt.Fprint(server, "234 "+oversized+"\r\n")
						return
					}
					_, _ = fmt.Fprint(server, "234 Begin TLS\r\n")
				}
				secure := tls.Server(server, serverCfg)
				if tc.mode == "implicit" {
					_, _ = fmt.Fprint(secure, "220 Ready\r\n")
				}
				if cmd, _ := bufio.NewReader(secure).ReadString('\n'); cmd != "FEAT\r\n" {
					_ = server.Close()
					return
				}
				_, _ = fmt.Fprint(secure, "211 "+oversized+"\r\n")
				_ = server.Close()
			}()
			ctrl, err := newFTPControlConn(client, tc.mode, clientCfg)
			if tc.oversizedPhase == "encrypted" {
				if err != nil {
					t.Fatal(err)
				}
				protocol := textproto.NewConn(ctrl)
				if _, _, err := protocol.ReadResponse(220); err != nil {
					t.Fatal(err)
				}
				if err := protocol.PrintfLine("FEAT"); err != nil {
					t.Fatal(err)
				}
				_, _, err = protocol.ReadResponse(211)
			}
			if !errors.Is(err, errFTPReplyTooLarge) {
				t.Fatalf("expected control reply size error, got %v", err)
			}
		})
	}
}
