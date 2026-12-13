package installstate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testCA returns a self-signed CA and a server certificate it signed whose
// name matches no host, like MySQL's auto-generated pair.
func testCA(t *testing.T, cn string) (caPEM string, server tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn + "_CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn + "_Server"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTpl, ca, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		tls.Certificate{Certificate: [][]byte{srvDER, caDER}, PrivateKey: srvKey}
}

// fakeMySQL speaks just enough of the protocol to upgrade to TLS.
func fakeMySQL(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				greeting := append([]byte{10}, []byte("5.7.26\x00")...)
				_, _ = c.Write(append([]byte{byte(len(greeting)), 0, 0, 0}, greeting...))
				req := make([]byte, 36)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				_ = tc.Handshake()
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestFetchServerCAAndPin(t *testing.T) {
	caPEM, cert := testCA(t, "MySQL_Auto_Generated")
	host, portStr, _ := net.SplitHostPort(fakeMySQL(t, cert))
	port, _ := strconv.Atoi(portStr)

	got, fp, err := FetchServerCA(context.Background(), host, port)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	wantFP, _ := CAFingerprint(caPEM)
	if fp != wantFP || strings.TrimSpace(got) != strings.TrimSpace(caPEM) {
		t.Fatalf("fetched CA fp %s, want %s", fp, wantFP)
	}

	// The pinned config accepts the chain despite the host-less server name,
	// and rejects a server signed by another CA.
	certs, _ := ParseCAPEM(got)
	_, otherCert := testCA(t, "Other")
	for _, tc := range []struct {
		name string
		srv  tls.Certificate
		ok   bool
	}{{"pinned CA", cert, true}, {"other CA", otherCert, false}} {
		srvConn, cliConn := net.Pipe()
		go func() {
			_ = tls.Server(srvConn, &tls.Config{Certificates: []tls.Certificate{tc.srv}, MinVersion: tls.VersionTLS12}).Handshake()
			srvConn.Close()
		}()
		err := tls.Client(cliConn, pinnedTLSConfig(certs)).Handshake()
		cliConn.Close()
		if (err == nil) != tc.ok {
			t.Errorf("%s: handshake err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestBuildDSNPinnedCA(t *testing.T) {
	caPEM, _ := testCA(t, "DSN")
	dsn := BuildDSN(DBState{Host: "db.example.com", Port: 3306, Name: "n", User: "u", TLS: true, TLSCAPEM: caPEM}, "p")
	if !strings.Contains(dsn, "tls=hpg-pinned-") {
		t.Errorf("pinned CA not used: %s", dsn)
	}
	// An unusable pin must not connect unverified: it falls back to tls=true.
	dsn = BuildDSN(DBState{Host: "db.example.com", Port: 3306, Name: "n", User: "u", TLS: true, TLSCAPEM: "garbage"}, "p")
	if !strings.Contains(dsn, "tls=true") {
		t.Errorf("bad pin should keep verified TLS: %s", dsn)
	}
}

func TestApplyDBTLSPolicyTLSOff(t *testing.T) {
	t.Setenv("DB_TLS_OFF", "true")
	st, err := ApplyDBTLSPolicy(DBState{Host: "db.example.com", TLS: true, TLSCAPEM: "x"})
	if err != nil || st.TLS || st.TLSCAPEM != "" {
		t.Errorf("DB_TLS_OFF: tls=%v ca=%q err=%v", st.TLS, st.TLSCAPEM, err)
	}
	t.Setenv("DB_REQUIRE_TLS", "true")
	if _, err := ApplyDBTLSPolicy(DBState{Host: "db.example.com", TLS: true}); err == nil {
		t.Error("DB_REQUIRE_TLS must still refuse when DB_TLS_OFF drops TLS")
	}
}
