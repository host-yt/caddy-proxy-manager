package installstate

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
)

// A pinned CA trusts exactly the certificates it lists. Self-signed MySQL
// servers (MySQL's auto-generated CA, shared hosting) name the server
// certificate after the product, not the host, so the chain is verified
// against the pinned CA and the host name is not compared.

var registeredCA sync.Map // config name -> struct{}

// ParseCAPEM returns the certificates in a PEM bundle; at least one is required.
func ParseCAPEM(caPEM string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := []byte(caPEM)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse CA certificate: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no PEM CERTIFICATE block found")
	}
	return certs, nil
}

// FirstCertPEM returns the first certificate of a bundle alone, as PEM, and
// whether it is a CA (a server leaf pinned instead breaks on renewal).
func FirstCertPEM(caPEM string) (string, bool, error) {
	certs, err := ParseCAPEM(caPEM)
	if err != nil {
		return "", false, err
	}
	c := certs[0]
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})), c.IsCA || (c.Version < 3 && c.Subject.String() == c.Issuer.String()), nil
}

// CAFingerprint is the SHA-256 fingerprint of the first certificate, in the
// colon-separated upper-case form openssl prints.
func CAFingerprint(caPEM string) (string, error) {
	certs, err := ParseCAPEM(caPEM)
	if err != nil {
		return "", err
	}
	return fingerprint(certs[0]), nil
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// pinnedTLSConfig returns a TLS config that accepts only a chain ending in
// one of the pinned CA certificates.
func pinnedTLSConfig(certs []*x509.Certificate) *tls.Config {
	// Only the first certificate is pinned: it is the one whose fingerprint
	// the operator compared.
	pool := x509.NewCertPool()
	pool.AddCert(certs[0])
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Verification is done in VerifyConnection below, against the pinned
		// pool only; the default check would also demand a matching host name.
		InsecureSkipVerify: true, //nolint:gosec // chain verified in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("database sent no certificate")
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
				Roots:         pool,
				Intermediates: inter,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			})
			if err != nil {
				return fmt.Errorf("database certificate is not signed by the pinned CA: %w", err)
			}
			return nil
		},
	}
}

// registerPinnedCA registers the pinned TLS config with the MySQL driver under
// a name derived from the PEM, so BuildDSN can reference it.
func registerPinnedCA(caPEM string) (string, error) {
	certs, err := ParseCAPEM(caPEM)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(caPEM))
	name := "hpg-pinned-" + hex.EncodeToString(sum[:8])
	if _, ok := registeredCA.Load(name); ok {
		return name, nil
	}
	if err := mysql.RegisterTLSConfig(name, pinnedTLSConfig(certs)); err != nil {
		return "", err
	}
	registeredCA.Store(name, struct{}{})
	return name, nil
}

// MySQL protocol bits for the STARTTLS-style SSLRequest packet.
const (
	clientLongPassword     = 0x00000001
	clientProtocol41       = 0x00000200
	clientSSL              = 0x00000800
	clientSecureConnection = 0x00008000
)

// FetchServerCA connects to a MySQL/MariaDB server, upgrades to TLS without
// verifying it and returns the CA the server presents (the last certificate
// of its chain) as PEM with its fingerprint. The caller must have the
// operator confirm the fingerprint: this is trust on first use.
func FetchServerCA(ctx context.Context, host string, port int) (caPEM, fp string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port)))
	if err != nil {
		return "", "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	// Initial handshake packet: 3-byte length, 1-byte sequence, payload.
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return "", "", fmt.Errorf("read server greeting: %w", err)
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if n <= 0 || n > 1<<16 {
		return "", "", errors.New("unexpected server greeting")
	}
	greeting := make([]byte, n)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return "", "", fmt.Errorf("read server greeting: %w", err)
	}
	if greeting[0] == 0xff {
		return "", "", errors.New("server refused the connection (host not allowed?)")
	}

	// SSLRequest: capabilities, max packet, charset, 23 reserved bytes.
	req := make([]byte, 4+32)
	req[0], req[3] = 32, hdr[3]+1
	binary.LittleEndian.PutUint32(req[4:], clientLongPassword|clientProtocol41|clientSSL|clientSecureConnection)
	binary.LittleEndian.PutUint32(req[8:], 1<<24)
	req[12] = 45 // utf8mb4_general_ci
	if _, err := conn.Write(req); err != nil {
		return "", "", fmt.Errorf("send TLS request: %w", err)
	}

	// Unverified on purpose: we are fetching the certificate to pin.
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // TOFU fetch, fingerprint confirmed by operator
	if err := tc.HandshakeContext(ctx); err != nil {
		return "", "", fmt.Errorf("TLS handshake (does the server support TLS?): %w", err)
	}
	chain := tc.ConnectionState().PeerCertificates
	if len(chain) == 0 {
		return "", "", errors.New("server sent no certificate")
	}
	ca := chain[len(chain)-1]
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})), fingerprint(ca), nil
}
