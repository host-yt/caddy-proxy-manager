package alert

import (
	"context"
	"testing"
)

// cert_failing fires on the TLS probe's verdict (route_certs.status='failed'),
// not only on pending_ssl, which the route lifecycle never writes.
func TestCertFailing_ProbeFailed(t *testing.T) {
	db := openAlertDB(t)
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`PRAGMA foreign_keys = OFF`,
		`INSERT INTO routes (id, service_id, caddy_node_id, domain, upstream_port, ssl_enabled, status)
		   VALUES (1, 1, 1, 'bad.example', 10001, 1, 'active'),
		          (2, 1, 1, 'good.example', 10002, 1, 'active'),
		          (3, 1, 1, 'off.example', 10003, 1, 'disabled'),
		          (4, 1, 1, 'manual.example', 10004, 1, 'active'),
		          (5, 1, 1, 'moved.example', 10005, 1, 'active'),
		          (6, 1, 1, 'overdue.example', 10006, 1, 'active')`,
		`INSERT INTO route_certs (route_id, domain, node_id, status, last_error) VALUES
		   (1, 'bad.example', 1, 'failed', 'served certificate does not cover bad.example'),
		   (2, 'good.example', 1, 'issued', NULL),
		   (3, 'off.example', 1, 'failed', 'x'),
		   (4, 'manual.example', 1, 'failed', 'stale: before the manual cert was attached'),
		   (5, 'moved.example', 2, 'failed', 'stale: probed on the node the route left')`,
		`INSERT INTO route_certs (route_id, domain, node_id, status, reason, last_error) VALUES
		   (6, 'overdue.example', 1, 'issued', 'certificate renewal overdue', 'certificate renewal overdue: expires soon')`,
		`INSERT INTO manual_certs (name, route_id, cert_pem, key_pem_enc, chain_pem, sans, not_before, not_after)
		   VALUES ('m', 4, 'x', '', '', '[]', '2020-01-01 00:00:00', '2090-01-01 00:00:00')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	got := certFailing(context.Background(), db, Config{CertStuckMinutes: 30})
	byDomain := map[string]Alert{}
	for _, a := range got {
		byDomain[a.Labels["domain"]] = a
	}
	if len(got) != 2 || byDomain["bad.example"].Detail == "" || byDomain["overdue.example"].Labels["phase"] != "renewal_overdue" {
		t.Fatalf("alerts = %+v, want bad.example and overdue.example", got)
	}
}
