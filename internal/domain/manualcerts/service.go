// Package manualcerts manages operator-imported TLS certificates.
// Private key material is stored encrypted via installstate.Manager (AES-256-GCM).
package manualcerts

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Record holds the parsed + stored representation of one imported cert.
type Record struct {
	ID         int64
	Name       string
	RouteID    sql.NullInt64
	CertPEM    string
	ChainPEM   string
	CommonName string
	SANs       []string
	NotBefore  time.Time
	NotAfter   time.Time
	CreatedAt  time.Time
}

// ExpiryStatus classifies a cert's proximity to expiry.
type ExpiryStatus string

const (
	StatusOK      ExpiryStatus = "ok"
	StatusWarn    ExpiryStatus = "warn"    // <30d
	StatusExpired ExpiryStatus = "expired" // past NotAfter
)

// DaysUntilExpiry returns days remaining (negative if expired).
func (r Record) DaysUntilExpiry() int {
	return int(time.Until(r.NotAfter).Hours() / 24)
}

// Expiry returns the expiry classification.
func (r Record) Expiry() ExpiryStatus {
	if time.Now().After(r.NotAfter) {
		return StatusExpired
	}
	if r.DaysUntilExpiry() < 30 {
		return StatusWarn
	}
	return StatusOK
}

// ImportInput carries raw PEM strings from the import form.
type ImportInput struct {
	Name         string
	RouteID      sql.NullInt64
	RouteBinding string
	CertPEM      string
	KeyPEM       string
	ChainPEM     string
}

// Service drives CRUD on manual_certs. Encrypt/Decrypt are injected from
// installstate.Manager so key derivation is centralised.
type Service struct {
	DB      func() *sql.DB
	Encrypt func(string) (string, error)
	Decrypt func(string) (string, error)
}

// Import validates, parses, and inserts a certificate. Returns the new record ID.
func (s *Service) Import(ctx context.Context, in ImportInput) (int64, error) {
	if in.CertPEM == "" || in.KeyPEM == "" {
		return 0, errors.New("cert PEM and key PEM are required")
	}

	// Validate cert+key pair and extract metadata.
	leaf, err := parseCertAndKey(in.CertPEM, in.KeyPEM)
	if err != nil {
		return 0, err
	}

	// An expired cert would be served as is: a loaded cert is never renewed.
	if time.Now().After(leaf.NotAfter) {
		return 0, fmt.Errorf("certificate expired on %s", leaf.NotAfter.UTC().Format("2006-01-02"))
	}
	// Only certificate blocks are stored in the clear.
	in.CertPEM = certificatesOnly(in.CertPEM)

	// Validate chain if provided (non-fatal warning becomes an error only if unparseable).
	if in.ChainPEM != "" {
		if err := validateChainPEM(in.ChainPEM); err != nil {
			return 0, fmt.Errorf("chain PEM: %w", err)
		}
	}

	// Encrypt the private key before storing.
	keyEnc, err := s.Encrypt(in.KeyPEM)
	if err != nil {
		return 0, fmt.Errorf("encrypt key: %w", err)
	}

	sans, err := json.Marshal(sanStrings(leaf))
	if err != nil {
		return 0, fmt.Errorf("marshal SANs: %w", err)
	}

	db := s.DB()
	if db == nil {
		return 0, errors.New("no database connection")
	}

	var routeID any
	if in.RouteID.Valid {
		routeID = in.RouteID.Int64
		if err := checkCoversRoute(ctx, db, leaf, in.RouteID.Int64, in.RouteBinding); err != nil {
			return 0, err
		}
	}

	res, err := db.ExecContext(ctx,
		`INSERT INTO manual_certs
		   (name, route_id, cert_pem, key_pem_enc, chain_pem, common_name, sans, not_before, not_after)
		 SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
		   FROM (SELECT 1) AS one
		  WHERE ? IS NULL OR EXISTS (SELECT 1 FROM routes WHERE id = ? AND route_binding = ?)`,
		in.Name, routeID, in.CertPEM, keyEnc,
		in.ChainPEM, leaf.Subject.CommonName, string(sans),
		leaf.NotBefore.UTC(), leaf.NotAfter.UTC(), routeID, routeID, in.RouteBinding,
	)
	if err != nil {
		return 0, fmt.Errorf("insert: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("import rows affected: %w", err)
	}
	if n != 1 {
		return 0, sql.ErrNoRows
	}
	return res.LastInsertId()
}

// List returns all manual certs ordered by expiry ascending.
func (s *Service) List(ctx context.Context) ([]Record, error) {
	db := s.DB()
	if db == nil {
		return nil, nil
	}
	rows, err := db.QueryContext(ctx,
		`SELECT id, name, route_id, cert_pem, chain_pem, common_name, sans, not_before, not_after, created_at
		   FROM manual_certs
		  ORDER BY not_after ASC`)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	defer rows.Close()

	var out []Record
	for rows.Next() {
		var r Record
		var sansJSON string
		var routeID sql.NullInt64
		if err := rows.Scan(&r.ID, &r.Name, &routeID, &r.CertPEM, &r.ChainPEM,
			&r.CommonName, &sansJSON, &r.NotBefore, &r.NotAfter, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		r.RouteID = routeID
		_ = json.Unmarshal([]byte(sansJSON), &r.SANs)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Delete removes a manual cert by ID.
func (s *Service) Delete(ctx context.Context, id int64) error {
	db := s.DB()
	if db == nil {
		return errors.New("no database connection")
	}
	_, err := db.ExecContext(ctx, "DELETE FROM manual_certs WHERE id = ?", id)
	return err
}

// ---- validation helpers ----

// parseCertAndKey verifies the PEM cert+key pair and returns the leaf cert.
func parseCertAndKey(certPEM, keyPEM string) (*x509.Certificate, error) {
	// tls.X509KeyPair checks that the key matches the cert's public key.
	tlsCert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("cert/key mismatch or invalid PEM: %w", err)
	}
	if len(tlsCert.Certificate) == 0 {
		return nil, errors.New("no certificate found in PEM")
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse leaf cert: %w", err)
	}
	return leaf, nil
}

// certificatesOnly drops everything but CERTIFICATE blocks, so a combined
// cert+key paste cannot leave the key in a plaintext column.
func certificatesOnly(in string) string {
	var out []byte
	rest := []byte(in)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return string(out)
		}
		if block.Type == "CERTIFICATE" {
			out = append(out, pem.EncodeToMemory(block)...)
		}
	}
}

// checkCoversRoute rejects a cert for none of the route's names: linking one
// stops certificate probing for the route, which would hide the mistake.
func checkCoversRoute(ctx context.Context, db *sql.DB, leaf *x509.Certificate, routeID int64, binding string) error {
	var domain, aliases string
	if err := db.QueryRowContext(ctx,
		"SELECT domain, COALESCE(aliases,'') FROM routes WHERE id = ? AND route_binding = ?",
		routeID, binding).Scan(&domain, &aliases); err != nil {
		return fmt.Errorf("linked route: %w", err)
	}
	for _, name := range append(strings.Split(aliases, ","), domain) {
		if name = strings.TrimSpace(name); name != "" && leaf.VerifyHostname(name) == nil {
			return nil
		}
	}
	return fmt.Errorf("certificate does not cover %s", domain)
}

// validateChainPEM ensures every PEM block in the chain is a valid certificate.
func validateChainPEM(chainPEM string) error {
	rest := []byte(strings.TrimSpace(chainPEM))
	if len(rest) == 0 {
		return nil
	}
	count := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("unexpected PEM block type %q in chain", block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("parse chain cert: %w", err)
		}
		count++
	}
	if count == 0 {
		return errors.New("no valid CERTIFICATE block in chain PEM")
	}
	return nil
}

// sanStrings collects SANs from a parsed cert as a string slice.
func sanStrings(c *x509.Certificate) []string {
	var out []string
	for _, d := range c.DNSNames {
		out = append(out, d)
	}
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}
