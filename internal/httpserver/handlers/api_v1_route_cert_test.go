package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// #168: GET /routes/{id} reports the certificate the node actually serves.
func TestAPIRouteGet_Certificate(t *testing.T) {
	db := wafAPIDB(t)
	get := func() map[string]json.RawMessage {
		t.Helper()
		rec := wafCall(t, db, func(h *APIHandlers) http.HandlerFunc { return h.RouteGet },
			http.MethodGet, "/api/v1/routes/7", "", 1, "client", map[string]string{"id": "7"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var body map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if _, ok := body["domain"]; !ok {
			t.Fatal("route fields missing from response")
		}
		return body
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	// Not probed yet: pending, nothing known.
	if got := string(get()["certificate"]); got != `{"id":null,"status":"pending","expires_at":null,"last_error":null}` {
		t.Fatalf("unprobed: %s", got)
	}

	fp := "ab12" + hex.EncodeToString(make([]byte, 30))
	exec(`INSERT INTO route_certs (route_id, domain, node_id, status, fingerprint, not_after, checked_at)
	      VALUES (7, 'locked.example', 1, 'issued', ?, '2027-03-01 02:00:00', CURRENT_TIMESTAMP)`, fp)
	if got := string(get()["certificate"]); got != `{"id":"`+fp+`","status":"issued","expires_at":"2027-03-01T02:00:00Z","last_error":null}` {
		t.Fatalf("issued: %s", got)
	}

	// Tenants get the generic reason, never the detail with the node address.
	exec(`UPDATE routes SET status='failed', last_error='POST http://10.66.0.3:2019/load' WHERE id=7`)
	exec(`UPDATE route_certs SET status='failed', reason='node unreachable',
	        last_error='dial 10.66.0.3:443: connect: connection refused' WHERE route_id = 7`)
	failed := get()
	if _, ok := failed["last_error"]; ok {
		t.Fatal("route response exposed the stored push error")
	}
	if got := string(failed["certificate"]); got != `{"id":"`+fp+`","status":"failed","expires_at":"2027-03-01T02:00:00Z","last_error":"node unreachable"}` {
		t.Fatalf("failed: %s", got)
	}

	// A row probed for another domain or node is stale: the route reads as
	// unprobed, not as the old (possibly issued) result.
	exec(`UPDATE route_certs SET status='issued', reason=NULL, last_error=NULL, node_id = 2 WHERE route_id = 7`)
	if got := string(get()["certificate"]); got != `{"id":null,"status":"pending","expires_at":null,"last_error":null}` {
		t.Fatalf("node moved: %s", got)
	}
	exec(`UPDATE route_certs SET node_id = 1, domain = 'old.example' WHERE route_id = 7`)
	if got := string(get()["certificate"]); got != `{"id":null,"status":"pending","expires_at":null,"last_error":null}` {
		t.Fatalf("domain changed: %s", got)
	}
	var c apiRouteCert

	// An attached manual cert wins over the probe; id is its leaf fingerprint.
	der, notAfter := selfSigned(t, "locked.example")
	sum := sha256.Sum256(der)
	exec(`INSERT INTO manual_certs (name, route_id, cert_pem, key_pem_enc, chain_pem, common_name, sans, not_before, not_after)
	      VALUES ('m', 7, ?, '', '', 'locked.example', '[]', '2020-01-01 00:00:00', ?)`,
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), notAfter.Format("2006-01-02 15:04:05"))
	c = apiRouteCert{}
	if err := json.Unmarshal(get()["certificate"], &c); err != nil {
		t.Fatal(err)
	}
	if c.Status != "issued" || c.ID == nil || *c.ID != hex.EncodeToString(sum[:]) || c.ExpiresAt == nil || !c.ExpiresAt.Equal(notAfter) {
		t.Fatalf("manual: %+v", c)
	}

	// No TLS on the route: certificate is null.
	exec(`UPDATE routes SET ssl_enabled = 0 WHERE id = 7`)
	if got := string(get()["certificate"]); got != "null" {
		t.Fatalf("ssl off: %s", got)
	}
}

// /admin/certs renders the probe's row; not_after is bound as a Go time, the
// same way routes.ProbeCerts writes it.
func TestCertsList_ShowsObservedCert(t *testing.T) {
	db := wafAPIDB(t)
	if _, err := db.Exec(`INSERT INTO route_certs (route_id, domain, node_id, status, fingerprint, not_after, checked_at)
		VALUES (7, 'locked.example', 1, 'issued', 'ab', ?, CURRENT_TIMESTAMP)`, time.Date(2027, 3, 1, 2, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	h := editFormHandlers(t, db)
	rec := httptest.NewRecorder()
	h.CertsList(rec, httptest.NewRequest(http.MethodGet, "/admin/certs", nil))
	body := rec.Body.String()
	if !strings.Contains(body, ">issued<") || !strings.Contains(body, "2027-03-01 02:00") {
		t.Fatalf("certs page lacks observed status/expiry:\n%s", body)
	}
}

func selfSigned(t *testing.T, host string) ([]byte, time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, notAfter
}
