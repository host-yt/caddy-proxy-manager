// Certificate observation: the panel learns what certificate a route actually
// serves by completing a TLS handshake against each serving node with
// SNI=domain. route.status=active only means the config push succeeded; with
// on-demand TLS the certificate is obtained at the first handshake, so this
// probe both triggers issuance and records its outcome in route_certs.
package routes

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

const (
	// Conservative: every probe of a route without a cert starts an ACME order
	// (on-demand TLS), so the first sweeps after an upgrade must not fire
	// hundreds of orders at once.
	certProbeBatch = 50
	// Long enough to cover an on-demand ACME order completing inside the
	// handshake; a timeout is treated as "still issuing", not as a failure.
	certHandshakeTimeout = 30 * time.Second
	// A route that has not served a valid certificate for this long is failed.
	CertFailAfter = 30 * time.Minute
	// Re-probe cadence: issued routes every 6h; a route without a valid cert
	// backs off 20m, 40m, 80m ... up to 6h. Let's Encrypt allows 5 failed
	// validations per account+hostname per hour and one on-demand order may
	// try two challenge types, so the probe keeps to at most two handshakes
	// (t=0, t=20m) inside any first hour and fewer after.
	certRecheckIssued = 6 * time.Hour
	certBackoffBase   = 20 * time.Minute
)

// certProbeOrdersPerSweep caps probes that may have started an ACME order.
// With on-demand TLS a handshake for a domain the node has no valid cert for
// can make Caddy order one. Let's Encrypt allows 300 new orders per account
// per 3 hours (refill ~100/h); one per one-minute sweep stays at <=60/h and
// leaves the rest for real visitors. Charged by outcome (mayHaveOrdered): a
// probe that finds a long-issued valid cert or never reaches the node is
// free, so routes that already have certs are not slowed down. A recheck of
// an issued route is charged only if the node served a different cert or
// none (recheckMayHaveOrdered). A var only so tests can raise it.
var certProbeOrdersPerSweep = 1

// certProbeUnissuedPass bounds a sweep (both passes run one probe at a time),
// so slow or unreachable nodes delay the next sweep by at most this; routes not
// reached stay due and are picked up by the next sweep.
const certProbeUnissuedPass = 45 * time.Second

// Cert statuses stored in route_certs.status and exposed by the API.
const (
	CertPending = "pending"
	CertIssued  = "issued"
	CertFailed  = "failed"
)

// Generic reasons, stored in route_certs.reason and the only cause the API
// shows tenants. The detailed error (with the node address) stays in
// last_error for admins.
const (
	ReasonUnreachable   = "node unreachable"
	ReasonTimeout       = "handshake timeout"
	ReasonHandshake     = "handshake failed"
	ReasonNoCert        = "no certificate presented"
	ReasonWrongName     = "certificate does not cover domain"
	ReasonExpired       = "certificate expired"
	ReasonNotYetValid   = "certificate not yet valid"
	ReasonManualExpired = "manual certificate expired"
	// ReasonRenewalOverdue goes with status issued: still served, not renewed.
	ReasonRenewalOverdue = "certificate renewal overdue"
)

// CertFingerprint is the certificate id used everywhere: hex SHA-256 of the
// leaf certificate's DER encoding (what `openssl x509 -fingerprint -sha256`
// prints, lowercase and without colons).
func CertFingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// certObservation is the outcome of one handshake.
type certObservation struct {
	leaf   *x509.Certificate // nil when no certificate was presented
	err    error             // detail, admin-only; nil = valid cert
	reason string            // generic cause, tenant-safe
	hard   bool              // definitive (expired, not yet valid), not transient
	// unreachable: no TLS listener was reached (no address, dial failed). It
	// says nothing about the certificate, so it never escalates to failed.
	unreachable bool
}

// probeDialer refuses link-local, multicast and unspecified targets (cloud
// metadata at 169.254.169.254 among them). Loopback and private ranges stay
// allowed: they are how single-node and WireGuard installs reach their node.
// The connect timeout is short on purpose: certHandshakeTimeout covers issuance
// inside the handshake, but a node whose :443 drops packets must not stall a sweep.
var probeDialer = &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	ip := ap.Addr().Unmap()
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("refusing to probe %s", ip)
	}
	return nil
}}

// probeCert dials addr (a node address the panel manages, never anything
// derived from the route domain) and handshakes with SNI=domain. Chain trust
// is deliberately not required: staging, a custom ACME CA or Pebble are all
// legitimate issuers. What counts is that the served leaf covers the domain
// and is inside its validity window.
func probeCert(ctx context.Context, addr, domain string, now time.Time) certObservation {
	ctx, cancel := context.WithTimeout(ctx, certHandshakeTimeout)
	defer cancel()
	raw, err := probeDialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return certObservation{err: fmt.Errorf("dial %s: %w", addr, err), reason: ReasonUnreachable, unreachable: true}
	}
	defer raw.Close()
	var leaf *x509.Certificate
	// Standard verification stays on. A cert from a non-public issuer (staging,
	// custom ACME CA, Pebble) or with a wrong name fails it, but the handshake
	// error still carries the served leaf, and the verdict that matters
	// (hostname + validity window) is made by hand below for every issuer.
	conn := tls.Client(raw, &tls.Config{
		ServerName: domain,
		MinVersion: tls.VersionTLS12, // Caddy's own floor
		// Captured here, not from ConnectionState, so a route enforcing mTLS
		// (which rejects us after presenting its cert) still yields the leaf.
		// Not a validation bypass (Sonar go:S4830): InsecureSkipVerify is off,
		// so chain + hostname verification still runs before this hook; it only
		// records the leaf, which this cert-status probe inspects by design.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 {
				leaf = cs.PeerCertificates[0]
			}
			return nil
		},
	})
	herr := conn.HandshakeContext(ctx)
	var verr *tls.CertificateVerificationError
	if leaf == nil && errors.As(herr, &verr) && len(verr.UnverifiedCertificates) > 0 {
		leaf = verr.UnverifiedCertificates[0]
	}
	if leaf == nil {
		switch {
		case herr == nil:
			return certObservation{err: errors.New("no certificate presented"), reason: ReasonNoCert}
		case errors.Is(herr, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			return certObservation{err: fmt.Errorf("handshake with %s: %w", addr, herr), reason: ReasonTimeout}
		default:
			return certObservation{err: fmt.Errorf("handshake with %s: %w", addr, herr), reason: ReasonHandshake}
		}
	}
	obs := certObservation{leaf: leaf}
	switch {
	case leaf.VerifyHostname(domain) != nil:
		// Soft: counts toward CertFailAfter like any other miss, so a node
		// briefly serving some other cert never fails a route on first sight.
		obs.err, obs.reason = fmt.Errorf("served certificate does not cover %s: %w", domain, leaf.VerifyHostname(domain)), ReasonWrongName
	case now.After(leaf.NotAfter):
		obs.err, obs.reason, obs.hard = fmt.Errorf("served certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339)), ReasonExpired, true
	case now.Before(leaf.NotBefore):
		obs.err, obs.reason, obs.hard = fmt.Errorf("served certificate not valid before %s", leaf.NotBefore.UTC().Format(time.RFC3339)), ReasonNotYetValid, true
	}
	return obs
}

// certStatus maps an observation onto issued/pending/failed. pendingSince is
// when the route was first seen without a valid cert (zero = not pending).
// Returns the status and the pendingSince to store (zero = clear it).
func certStatus(obs certObservation, pendingSince, now time.Time) (string, time.Time) {
	if obs.err == nil && obs.leaf != nil {
		return CertIssued, time.Time{}
	}
	if obs.unreachable {
		// Nothing learned about the cert: report pending, leave the clock alone.
		return CertPending, pendingSince
	}
	if pendingSince.IsZero() {
		pendingSince = now
	}
	if obs.hard || now.Sub(pendingSince) >= CertFailAfter {
		return CertFailed, pendingSince
	}
	return CertPending, pendingSince
}

// renewalOverdue reports a served cert with under 1/6 of its lifetime left.
// Caddy renews at 1/3, so by then renewal has been failing for a while.
// Lifetimes under a week are skipped: the 6h recheck is too coarse for them.
func renewalOverdue(notBefore, notAfter, now time.Time) bool {
	life := notAfter.Sub(notBefore)
	return life >= 7*24*time.Hour && notAfter.Sub(now) < life/6
}

// certNextCheck is when a route is probed again: issued every 6h, otherwise
// exponential backoff from 10m (failCount = consecutive misses, >= 1).
func certNextCheck(status string, failCount int, now time.Time) time.Time {
	if status == CertIssued {
		return now.Add(certRecheckIssued)
	}
	d := certBackoffBase
	for i := 1; i < failCount && d < certRecheckIssued; i++ {
		d *= 2
	}
	return now.Add(min(d, certRecheckIssued))
}

// certProbeAddr picks the address to reach the node's :443 from the node row:
// the admin URL host (the docker service name or WireGuard IP the panel
// already talks to), else wg_ip, public_ip, public_hostname. Probing the node
// directly, not the public domain, avoids reading a CDN's edge certificate.
func certProbeAddr(apiURL, wgIP, publicIP, publicHost string) string {
	host := ""
	if caddyapi.AdminSocketPath(apiURL) == "" {
		if u, err := url.Parse(apiURL); err == nil {
			host = u.Hostname()
		}
	}
	for _, h := range []string{host, wgIP, publicIP, publicHost} {
		if h != "" {
			return net.JoinHostPort(h, certProbePort)
		}
	}
	return ""
}

// certProbePort is Caddy's HTTPS listener (srv0 listens on :443); a var only
// so tests can point the probe at an httptest server.
var certProbePort = "443"

// ProbeCerts handshakes with every SSL route/node pair that is due and records the
// served certificate in route_certs. Leader-only ticker; bounded concurrency.
// Only admin-approved nodes are probed. Routes with an attached manual
// certificate are skipped - the API reports the manual_certs row for them.
// A new serving node or a changed domain is due at once and starts from scratch.
func (s *Service) ProbeCerts(ctx context.Context) {
	if s.DB == nil {
		return
	}
	// One budget and one deadline for the whole sweep, so neither pass can
	// overshoot the cap. Probes run one at a time for the same reason.
	budget := certProbeOrdersPerSweep
	deadline := time.Now().Add(certProbeUnissuedPass)
	spent := func() bool { return budget <= 0 || ctx.Err() != nil || time.Now().After(deadline) }

	// Rechecks of routes last seen with a valid cert. One that finds the same
	// cert started nothing; one that finds a different cert or none may have
	// made Caddy order one (e.g. a node that lost its cert storage), so it is
	// charged like any other.
	rechecks := func() {
		for _, t := range s.certProbeTargets(ctx, true) {
			if spent() {
				return
			}
			if recheckMayHaveOrdered(s.probeAndStore(ctx, t), t.fingerprint) {
				budget--
			}
		}
	}
	// Everything else (never probed, no or wrong cert, stale row) may make
	// Caddy order a certificate. Fewest misses then newest first.
	unissued := func() {
		for _, t := range s.certProbeTargets(ctx, false) {
			if spent() {
				return
			}
			if mayHaveOrdered(s.probeAndStore(ctx, t), time.Now().UTC()) {
				budget--
			}
		}
	}
	// The pass that goes first alternates per sweep, so neither can starve
	// the other: a node whose rechecks keep spending the budget (or keep
	// timing out) does not hold new routes on any node at pending for hours.
	if s.certProbeSweeps.Add(1)%2 == 0 {
		rechecks()
		unissued()
	} else {
		unissued()
		rechecks()
	}
}

// recheckMayHaveOrdered charges a recheck of an issued route unless the node
// was not reached or served exactly the certificate stored for the route.
// (mayHaveOrdered's "issued over a day ago" rule would wrongly charge a cert
// renewed within the day at each of its rechecks.)
func recheckMayHaveOrdered(obs certObservation, stored sql.NullString) bool {
	if obs.unreachable {
		return false
	}
	return obs.err != nil || obs.leaf == nil || !stored.Valid || CertFingerprint(obs.leaf) != stored.String
}

// mayHaveOrdered reports whether a probe could have made Caddy start an ACME
// order. Free: the node was never reached, or it already served a valid cert
// for the domain that was issued over a day ago (an existing cert, e.g. on a
// route that predates the probe). Anything else is charged.
func mayHaveOrdered(obs certObservation, now time.Time) bool {
	if obs.unreachable {
		return false
	}
	if obs.err == nil && obs.leaf != nil && now.Sub(obs.leaf.NotBefore) > 24*time.Hour {
		return false
	}
	return true
}

// probeAndStore probes one route and upserts its observation.
func (s *Service) probeAndStore(ctx context.Context, t certProbeTarget) certObservation {
	now := time.Now().UTC()
	var obs certObservation
	if t.addr == "" {
		obs = certObservation{err: errors.New("node has no address the panel can probe"),
			reason: ReasonUnreachable, unreachable: true}
	} else {
		obs = probeCert(ctx, t.addr, t.domain, now)
	}
	status, ps := certStatus(obs, t.pendingSince.Time, now)
	failCount := 0
	if status != CertIssued {
		failCount = t.failCount + 1
	}
	// Keep the last seen cert when this probe saw none (transient error).
	fp, na := t.fingerprint, t.notAfter
	if obs.leaf != nil {
		fp = sql.NullString{String: CertFingerprint(obs.leaf), Valid: true}
		na = sql.NullTime{Time: obs.leaf.NotAfter.UTC(), Valid: true}
	}
	var lastErr, reason, psArg any
	if obs.err != nil {
		lastErr, reason = truncErr(obs.err), obs.reason
	} else if obs.leaf != nil && renewalOverdue(obs.leaf.NotBefore, obs.leaf.NotAfter, now) {
		reason = ReasonRenewalOverdue
		lastErr = ReasonRenewalOverdue + ": expires " + obs.leaf.NotAfter.UTC().Format("2006-01-02 15:04 UTC")
	}
	if !ps.IsZero() {
		psArg = ps.UTC()
	}
	// #nosec G202 -- only the dialect's constant upsert clause is concatenated; every value is bound.
	if _, err := s.DB.ExecContext(ctx,
		`INSERT INTO route_certs (route_id, domain, node_id, status, fingerprint, not_after, reason, last_error,
		                          fail_count, pending_since, checked_at, next_check_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) `+
			store.Upsert("route_id, node_id", "domain", "status", "fingerprint", "not_after", "reason",
				"last_error", "fail_count", "pending_since", "checked_at", "next_check_at"),
		t.id, t.domain, t.nodeID, status, fp, na, reason, lastErr,
		failCount, psArg, now, certNextCheck(status, failCount, now)); err != nil {
		s.Logger.Warn("certprobe: store", "route_id", t.id, "node_id", t.nodeID, "err", err)
	}
	return obs
}

// certProbeTarget is one route due for a probe, with its previous observation
// (zero values when it has none or the row is stale).
type certProbeTarget struct {
	id, nodeID             int64
	domain, addr           string
	fingerprint            sql.NullString
	notAfter, pendingSince sql.NullTime
	failCount              int
}

// certProbeTargets lists route/node pairs due for a probe. issued=true: pairs whose
// current observation is "issued", oldest-due first. issued=false: all other
// due routes (no observation, not issued, or a stale row), fewest consecutive
// misses first, then newest route: a route just created or never checked is
// not queued behind a backlog, and routes that keep failing go last instead
// of using the order budget ahead of everything older. Each list has its
// own LIMIT, so neither crowds out the other.
func (s *Service) certProbeTargets(ctx context.Context, issued bool) []certProbeTarget {
	now := time.Now().UTC()
	cond, order := "c.status = 'issued'", "c.next_check_at ASC, r.id ASC, n.id ASC"
	if !issued {
		cond, order = "(c.route_id IS NULL OR c.status <> 'issued')", "COALESCE(c.fail_count,0) ASC, r.id DESC, (n.id <> r.caddy_node_id), n.id ASC"
	}
	// #nosec G202 -- cond/order are the constant fragments above; every value is bound.
	rows, err := s.DB.QueryContext(ctx, `
		SELECT r.id, r.domain, n.id, n.api_url, COALESCE(n.wg_ip,''), COALESCE(n.public_ip,''),
		       COALESCE(n.public_hostname,''), c.fingerprint, c.not_after, c.pending_since, COALESCE(c.fail_count,0)
		  FROM routes r
		  JOIN (
		      SELECT id AS route_id, caddy_node_id AS node_id FROM routes WHERE caddy_node_id IS NOT NULL
		      UNION
		      SELECT route_id, node_id FROM route_node_assignments
		  ) serving ON serving.route_id = r.id
		  JOIN caddy_nodes n ON n.id = serving.node_id
		  LEFT JOIN route_certs c ON c.route_id = r.id AND c.domain = r.domain AND c.node_id = n.id
		 WHERE r.ssl_enabled = 1 AND r.domain_verified = 1
		   AND r.status IN ('active','pending_ssl')
		   AND (r.expires_at IS NULL OR r.expires_at > CURRENT_TIMESTAMP)
		   AND n.is_enabled = 1 AND n.approved_at IS NOT NULL AND n.health_status <> 'down'
		   AND NOT EXISTS (SELECT 1 FROM manual_certs m WHERE m.route_id = r.id)
		   AND (c.route_id IS NULL OR c.next_check_at IS NULL OR c.next_check_at <= ?)
		   AND `+cond+`
		 ORDER BY `+order+`
		 LIMIT ?`, now, certProbeBatch)
	if err != nil {
		s.Logger.Warn("certprobe: list routes", "err", err)
		return nil
	}
	defer rows.Close()
	var targets []certProbeTarget
	for rows.Next() {
		var t certProbeTarget
		var apiURL, wgIP, pubIP, pubHost string
		if err := rows.Scan(&t.id, &t.domain, &t.nodeID, &apiURL, &wgIP, &pubIP, &pubHost,
			&t.fingerprint, &t.notAfter, &t.pendingSince, &t.failCount); err != nil {
			s.Logger.Warn("certprobe: scan", "err", err)
			continue
		}
		t.addr = certProbeAddr(apiURL, wgIP, pubIP, pubHost)
		targets = append(targets, t)
	}
	if err := rows.Err(); err != nil {
		s.Logger.Warn("certprobe: rows", "err", err)
	}
	return targets
}
