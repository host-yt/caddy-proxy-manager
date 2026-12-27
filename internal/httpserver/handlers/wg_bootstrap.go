package handlers

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/wgpeer"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// WGBootstrapHandler serves the customer-side WG tunnel configuration:
//
//	GET|POST /api/wg/bootstrap                → text/plain WireGuard .conf
//	GET /api/wg/install.sh                    → bash installer (stub that prompts for the token without one)
//	GET /api/wg/status                        → handshake status for the create-tunnel card
//	GET /api/node/wg/peers                    → node-agent pulls peer list (Authorization: Bearer only)
//
// All endpoints are unauthenticated by session/cookie - they rely on
// the single-shot bootstrap token (24h TTL) or per-node API token.
// Rate-limited per IP via Redis to slow brute-force enumeration.
// Tokens are never accepted from a query string: URLs land in access logs,
// shell history and process listings (NODE_WG-03).
type WGBootstrapHandler struct {
	DB          func() *sql.DB
	Logger      *slog.Logger
	Peers       *wgpeer.Service
	RDB         *redis.Client
	PerIPPerMin int    // 0 disables
	AppURL      string // configured panel URL (cfg.App.URL); MUST be trusted source for installer script base
	// OnWstunnelHealthy fires when a node's wstunnel_healthy flips in EITHER
	// direction. The WSS /wg-tunnel route is health-gated AND ignored by drift,
	// so this resync is the only thing that adds it (healthy) or removes the
	// stale route (unhealthy). Also fired when geoip_db_present changes.
	OnWstunnelHealthy func(nodeID int64)
}

// bootstrapToken reads the token from an `Authorization: Bearer` header, or
// from a POSTed form body (the panel's .conf download button). Never the query.
func bootstrapToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		if t := strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")); t != "" {
			return t
		}
	}
	if r.Method == http.MethodPost {
		return strings.TrimSpace(r.PostFormValue("token"))
	}
	return ""
}

// validBootstrapToken checks the token matches its known shape: 192 lowercase
// hex chars (issueBootstrap in internal/domain/wgpeer hex-encodes 96 random
// bytes). InstallScript interpolates the token into a root shell script, so a
// length-only check let a 192-char `$(...)` payload through to root RCE.
func validBootstrapToken(t string) bool {
	if len(t) != 192 {
		return false
	}
	for _, r := range t {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func (h *WGBootstrapHandler) rateLimited(r *http.Request) bool {
	if h.PerIPPerMin <= 0 || h.RDB == nil {
		return false
	}
	ip := security.ClientIP(r)
	key := "hpg:wgboot:rl:" + ip
	ctx, cancel := context.WithTimeout(r.Context(), 200*time.Millisecond)
	defer cancel()
	n, err := middleware.IncrWithTTL(ctx, h.RDB, key, time.Minute)
	if err != nil {
		return false
	}
	return int(n) > h.PerIPPerMin
}

// BootstrapConf serves GET|POST /api/wg/bootstrap.
func (h *WGBootstrapHandler) BootstrapConf(w http.ResponseWriter, r *http.Request) {
	if h.rateLimited(r) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	token := bootstrapToken(r)
	if !validBootstrapToken(token) {
		http.Error(w, "bootstrap token invalid or expired", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	res, err := h.Peers.ConsumeBootstrap(ctx, token)
	if err != nil {
		if errors.Is(err, wgpeer.ErrTokenInvalid) {
			http.Error(w, "bootstrap token invalid or expired", http.StatusForbidden)
			return
		}
		h.Logger.Warn("wg bootstrap", "err", err)
		http.Error(w, "bootstrap failed", http.StatusInternalServerError)
		return
	}
	body := wgpeer.RenderConfig(res)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition",
		`attachment; filename="hostyt-tunnel-`+strconv.FormatInt(res.Peer.ID, 10)+`.conf"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(body))
}

// Pinned wstunnel release: version + per-arch sha256 of the linux tarball.
// Bump together (fetch checksums.txt from the release) - never unpin to "latest".
const wstunnelVersion = "11.0.0"

var wstunnelSHA256 = map[string]string{
	"amd64": "9708a99717b5a951453c2ff7c14c25d3418d02ca7fcb96fdb382a8f2083bab5e",
	"arm64": "b86abf73e340ed0c3ff9a77a5458aa27213784920ec65513132b36def45edc94",
	"armv7": "50e2855b527869b77402a902b58b83872ddd24271550df289b54729836c8abbc",
}

// installTransport carries node-level tunnel transport info for script rendering.
type installTransport struct {
	Mode          string // "udp"|"wss"|"auto"
	WssURL        string // e.g. "wss://p1-tunel.node.example.com/wg-tunnel" (empty when mode=udp)
	ListenPort    int    // node WG listen port; wstunnel client must forward to this, not a hardcoded default
	Misconfigured bool   // non-UDP transport selected but no backend wstunnel port: emitting WSS would strand the client
	LookupFailed  bool   // transient DB error: caller must 503, NOT fall open to a UDP script
}

// queryInstallTransport fetches transport mode + WSS URL for a token WITHOUT
// consuming it. Token validity is still enforced so it can't be probed.
//
// WSS is only emitted when a backend wstunnel port exists AND the node recently
// reported a healthy wstunnel server (the Caddy /wg-tunnel route is built under
// the same conditions in buildNodePush). Otherwise:
//   - "wss"  -> Misconfigured (forced WSS can't work; caller must 503, not ship a broken installer)
//   - "auto" -> silently degrade to a plain UDP install (auto already prefers UDP)
//
// A DB error sets LookupFailed (caller 503s) instead of failing open to UDP: a
// transient timeout must not hand a UDP script to a forced-WSS node whose .conf
// the separate /bootstrap call will rewrite to 127.0.0.1:51822.
func queryInstallTransport(ctx context.Context, db *sql.DB, token string) installTransport {
	var transport, endpoint string
	var listenPort int
	var wstPort sql.NullInt64
	var wstHealthy sql.NullBool
	var wstReportedFresh sql.NullBool
	// Transport metadata must remain available AFTER the bootstrap token is
	// consumed: a WSS install that fetched the .conf then failed mid-way needs
	// the WSS repair block on rerun. We gate on the row existing, not on
	// consumed_at/expiry (the .conf fetch itself enforces single-shot in
	// ConsumeBootstrap; this lookup returns no secrets).
	err := db.QueryRowContext(ctx,
		`SELECT COALESCE(cn.tunnel_transport,'udp'), COALESCE(cn.tunnel_endpoint,''),
		        COALESCE(cn.tunnel_listen_port,51821), cn.tunnel_wstunnel_port,
		        cn.tunnel_wstunnel_healthy,
		        cn.tunnel_wstunnel_reported_at > `+store.DateSub(3, "MINUTE")+`
		   FROM customer_wg_bootstrap b
		   JOIN customer_wg_peer p ON p.id = b.peer_id
		   JOIN caddy_nodes cn ON cn.id = p.node_id
		  WHERE b.token = ?`,
		token).Scan(&transport, &endpoint, &listenPort, &wstPort, &wstHealthy, &wstReportedFresh)
	if errors.Is(err, sql.ErrNoRows) {
		return installTransport{Mode: "udp"} // unknown/expired token: UDP script (bootstrap fetch 403s anyway)
	}
	if err != nil {
		return installTransport{LookupFailed: true} // transient: 503, do not fall open
	}
	if transport == "udp" {
		return installTransport{Mode: "udp"}
	}
	// Derive hostname from endpoint (strip :port).
	hostname := endpoint
	if h, _, err2 := net.SplitHostPort(endpoint); err2 == nil && h != "" {
		hostname = h
	}
	// WSS is only safe to advertise when: a valid backend port exists, the
	// hostname is shell-safe (interpolated into a root script), AND the node has
	// reported a healthy wstunnel within the freshness window. The "never
	// reported" case (NULL healthy) is allowed so a just-enabled node isn't
	// blocked before its first heartbeat; a node that reports unhealthy/stale is
	// withheld - that closes the "panel advertises WSS the node can't serve" gap.
	healthOK := !wstHealthy.Valid || (wstHealthy.Bool && wstReportedFresh.Valid && wstReportedFresh.Bool)
	hasBackend := wstPort.Valid && wstPort.Int64 > 0 && wstPort.Int64 < 65536 && validWSSHost(hostname) && healthOK
	if !hasBackend {
		if transport == "wss" {
			return installTransport{Mode: "wss", Misconfigured: true}
		}
		return installTransport{Mode: "udp"} // auto degrades to UDP
	}
	if listenPort < 1 || listenPort > 65535 {
		listenPort = 51821
	}
	return installTransport{
		Mode:       transport,
		WssURL:     "wss://" + hostname + "/wg-tunnel",
		ListenPort: listenPort,
	}
}

// validWSSHost accepts only DNS-hostname / IP-literal characters. It rejects
// every shell metacharacter ($ ( ) ` | ; space /), so the host is safe to
// embed in the root installer's systemd unit + echo lines.
func validWSSHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

// shellSafeURL: url.Parse accepts "$(cmd)", and APP_URL is written into the
// installer that runs as root.
var shellSafeURL = regexp.MustCompile(`^https://[A-Za-z0-9._~%:/\[\]-]+$`)

// InstallScript serves GET /api/wg/install.sh. Without a token it returns a
// stub that prompts for one and re-fetches with it in a header, so the
// one-command `curl … | sudo bash` never carries the token in a URL or argv.
// With a valid bearer token it returns the installer with the token embedded.
func (h *WGBootstrapHandler) InstallScript(w http.ResponseWriter, r *http.Request) {
	if h.rateLimited(r) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	token := bootstrapToken(r)
	if token != "" && !validBootstrapToken(token) {
		http.Error(w, "malformed token", http.StatusBadRequest)
		return
	}
	// Base URL MUST come from configured AppURL, not request headers,
	// otherwise an attacker can spoof X-Forwarded-Host and the bash
	// script tells the victim to `curl attacker.com/.../?token=`.
	// Validate that AppURL parses with an https scheme + host - operator
	// typo (`evil.com` without scheme) would otherwise still produce a
	// dial-able-by-shell relative-looking host.
	base := ""
	if h.AppURL != "" {
		if u, err := url.Parse(h.AppURL); err == nil && u.Scheme == "https" && u.Host != "" && shellSafeURL.MatchString(h.AppURL) {
			base = strings.TrimRight(h.AppURL, "/")
		} else {
			h.Logger.Warn("install script: AppURL invalid, refusing render",
				"app_url_set", h.AppURL != "")
			http.Error(w, "install URL not configured (operator must set APP_URL to https://...)", http.StatusServiceUnavailable)
			return
		}
	} else {
		http.Error(w, "install URL not configured (operator must set APP_URL)", http.StatusServiceUnavailable)
		return
	}
	if token == "" {
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(renderInstallStub(base)))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	transport := installTransport{Mode: "udp"}
	if db := h.DB(); db != nil {
		transport = queryInstallTransport(ctx, db, token)
	}
	// Transient DB error: 503 + retry, never fall open to a UDP script (a
	// forced-WSS node's .conf would still be rewritten to the local wstunnel).
	if transport.LookupFailed {
		h.Logger.Warn("install script: transport lookup failed", "token_fp", tokenFingerprint(token))
		w.Header().Set("Retry-After", "5")
		http.Error(w, "tunnel transport lookup failed, retry in a few seconds", http.StatusServiceUnavailable)
		return
	}
	// Refuse to ship a forced-WSS installer with no backend port / unhealthy
	// node - it would rewrite the client to a local wstunnel with nowhere to go.
	if transport.Misconfigured {
		h.Logger.Error("install script: wss transport without a serving backend", "token_fp", tokenFingerprint(token))
		http.Error(w, "tunnel transport not ready (node not serving WSS yet, or wstunnel port unset)", http.StatusServiceUnavailable)
		return
	}
	script := renderInstallScript(base, token, transport)
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(script))
}

// NodePeersPull serves GET /api/node/wg/peers - called by hpg-node-agent
// every ~30s. Authenticated by per-node token (caddy_nodes.join_secret
// or a dedicated tunnel_node_token; for now reuse the join secret).
func (h *WGBootstrapHandler) NodePeersPull(w http.ResponseWriter, r *http.Request) {
	// Header only - a query-string token would end up in access/proxy logs.
	token := bearerHeaderOnly(r)
	if token == "" {
		http.Error(w, "missing node_token", http.StatusUnauthorized)
		return
	}
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var nodeID int64
	if err := db.QueryRowContext(ctx,
		`SELECT id FROM caddy_nodes WHERE agent_token_hash IS NOT NULL AND agent_token_hash = SHA2(?, 256) LIMIT 1`,
		token).Scan(&nodeID); err != nil {
		// Log every miss so misconfigured agents are visible instead of
		// silently looping 403 every 30s with no signal.
		h.Logger.Warn("node-agent token mismatch", "ip", security.ClientIP(r), "token_fp", tokenFingerprint(token))
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	// Capability is negotiated on this request, not read from what a previous
	// agent build reported. A downgraded agent applies the peer set it is
	// given as a whole: handing it PSK-bearing peers it cannot express would
	// silently drop every one of those tunnels on the next syncconf. Its
	// current config still works, so refusing is what keeps it working.
	capable := r.Header.Get("X-HPG-Agent-PSK") == "1"
	// Record what THIS request declared before the peer lookup reads it back:
	// PeersForNode gates PSK delivery on the stored flag, and nothing else on
	// the pull path ever raises it. An agent upgraded after a rollback would
	// otherwise be served a keyless peer set and read that as "the panel
	// dropped every key". Fail closed - a peer set built on a capability we
	// failed to record is exactly how that goes wrong.
	if err := h.setPSKCapability(ctx, db, r, nodeID, capable); err != nil {
		h.Logger.Error("could not record the node-agent preshared-key capability",
			"node_id", nodeID, "err", err)
		http.Error(w, "capability write failed", http.StatusInternalServerError)
		return
	}
	// `capable` decides both what this snapshot contains and what it claims:
	// keys are included exactly when psk_managed is stated. The stored flag
	// is never read back here, so nothing that writes it (a stats report from
	// an older agent, a rollback) can produce a keyless "authoritative" set.
	peers, err := h.Peers.PeersForNode(ctx, nodeID, capable)
	if err != nil {
		http.Error(w, "lookup failed", http.StatusInternalServerError)
		return
	}
	// Decided from the same peer set that is served: a separate count could
	// see the node disabled (no peers) and miss PSK peers that the fetch
	// returns once it is re-enabled.
	if !capable {
		withPSK := 0
		for _, p := range peers {
			if p.HasPSK {
				withPSK++
			}
		}
		if withPSK > 0 {
			h.Logger.Error("node-agent does not support preshared keys but this node has peers that use them; refusing to serve a peer set that would drop them",
				"node_id", nodeID, "psk_peers", withPSK)
			http.Error(w, "node-agent predates preshared-key support; upgrade it, or rotate these peers' keys to drop their PSKs", http.StatusConflict)
			return
		}
	}
	// JSON: { "psk_managed": true, "peers": [ { "pubkey": "...", "allowed_ip": "100.96.5.42/32", "status": "active" } ] }
	var b strings.Builder
	b.WriteString(`{`)
	if capable {
		// States that this peer set is the authoritative preshared-key view,
		// so the agent may treat a missing preshared_key as "no key" and clear
		// the live one. Without it removal stays something we never said.
		b.WriteString(`"psk_managed":true,`)
	}
	b.WriteString(`"peers":[`)
	for i, p := range peers {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"pubkey":"`)
		b.WriteString(jsonEsc(p.Pubkey))
		b.WriteString(`","allowed_ip":"`)
		b.WriteString(jsonEsc(p.AssignedIP))
		b.WriteString(`/32","status":"`)
		b.WriteString(jsonEsc(p.Status))
		b.WriteString(`"`)
		// omitempty: an agent that predates PSK support never sees the key
		// (PeersForNode was told not to include it).
		if p.PresharedKey != "" {
			b.WriteString(`,"preshared_key":"`)
			b.WriteString(jsonEsc(p.PresharedKey))
			b.WriteString(`"`)
		}
		b.WriteString(`}`)
	}
	b.WriteString(`]}`)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(b.String()))
}

// PeerStatus serves GET /api/wg/status (bearer token) used by the create-tunnel
// wizard to live-poll whether the customer has finished install. Works after
// the config download consumed the token, but only until it expires. Returns
// minimal JSON: { "status": "pending|active", "last_handshake": "RFC3339|null" }
func (h *WGBootstrapHandler) PeerStatus(w http.ResponseWriter, r *http.Request) {
	if h.rateLimited(r) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	token := bootstrapToken(r)
	if !validBootstrapToken(token) {
		http.Error(w, "missing token", http.StatusBadRequest)
		return
	}
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	var status string
	var hs sql.NullTime
	// NOW(), not a Go timestamp: expires_at is written on the DB clock (see
	// issueBootstrap), and the SQLite driver rewrites NOW() itself.
	err := db.QueryRowContext(ctx,
		`SELECT p.status, p.last_handshake_at
		   FROM customer_wg_bootstrap b
		   JOIN customer_wg_peer p ON p.id = b.peer_id
		  WHERE b.token = ? AND b.expires_at > NOW()`, token).Scan(&status, &hs)
	if err != nil {
		http.Error(w, "unknown token", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	hsField := "null"
	if hs.Valid {
		hsField = `"` + hs.Time.UTC().Format(time.RFC3339) + `"`
	}
	_, _ = w.Write([]byte(`{"status":"` + jsonEsc(status) + `","last_handshake":` + hsField + `}`))
}

// NodeHandshakeReport receives POST /api/node/wg/handshakes from the
// node-agent: `{"reports":[{"pubkey":"...","last_handshake":"RFC3339"}]}`.
// Updates last_handshake_at so the UI can show "Connected".
func (h *WGBootstrapHandler) NodeHandshakeReport(w http.ResponseWriter, r *http.Request) {
	// Header only - a query-string token would end up in access/proxy logs.
	token := bearerHeaderOnly(r)
	if token == "" {
		http.Error(w, "missing node_token", http.StatusUnauthorized)
		return
	}
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var nodeID int64
	if err := db.QueryRowContext(ctx,
		`SELECT id FROM caddy_nodes WHERE agent_token_hash IS NOT NULL AND agent_token_hash = SHA2(?, 256) LIMIT 1`,
		token).Scan(&nodeID); err != nil {
		// Log every miss so misconfigured agents are visible instead of
		// silently looping 403 every 30s with no signal.
		h.Logger.Warn("node-agent token mismatch", "ip", security.ClientIP(r), "token_fp", tokenFingerprint(token))
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	// Cap the body: this endpoint is in the public group (no APIKeyAuth/CSRF
	// size limit), so an authenticated node-token holder could otherwise
	// stream an unbounded form into memory.
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	type report struct {
		Pubkey        string `json:"pubkey"`
		LastHandshake string `json:"last_handshake"`
	}
	var reports []report
	now := time.Now()
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			Reports []report `json:"reports"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		reports = body.Reports
	} else if err := r.ParseForm(); err == nil {
		// Form fallback: pubkey fields only, stamped with receive time.
		for _, pk := range r.Form["pubkey"] {
			reports = append(reports, report{Pubkey: pk})
		}
	}
	if len(reports) == 0 {
		http.Error(w, "no reports", http.StatusBadRequest)
		return
	}
	whens := make([]time.Time, len(reports))
	for i, rep := range reports {
		whens[i] = now
		if rep.LastHandshake == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, rep.LastHandshake)
		if err != nil {
			http.Error(w, "bad last_handshake", http.StatusBadRequest)
			return
		}
		if t.Before(now) { // never record a future handshake
			whens[i] = t
		}
	}
	for i, rep := range reports {
		_, _ = db.ExecContext(ctx,
			`UPDATE customer_wg_peer SET last_handshake_at=? WHERE node_id=? AND pubkey=?`,
			whens[i], nodeID, rep.Pubkey)
	}
	w.WriteHeader(http.StatusNoContent)
}

// bearerHeaderOnly extracts the node token from the Authorization Bearer
// header only. Query-string acceptance was removed: durable node tokens
// in a URL leak into access/proxy logs (NODE_WG-03); the agent always
// sends the header, so no functional loss.
func bearerHeaderOnly(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	return ""
}

// maxLinkBytesPerSec bounds the plausible per-peer transfer rate used to clamp
// reported bandwidth deltas (NODE_WG-02). 100 Gbps is a generous ceiling no
// realistic customer WG tunnel approaches, so normal traffic is never clamped.
const maxLinkBytesPerSec = 100_000_000_000 / 8

// bandwidthFirstReportWindow is the assumed elapsed time when no prior report
// timestamp is known (process just started). Bounded rather than unbounded so
// even a first report can't claim an arbitrary byte count.
const bandwidthFirstReportWindow = time.Hour

// lastStatsReport tracks, per node+pubkey, the wall-clock time of the last
// accepted stats report. In-memory only (resets on restart) - it exists to
// bound implausible deltas, not as a source of truth; DB counters remain so.
var lastStatsReport sync.Map // key: "<nodeID>|<pubkey>" -> time.Time

// bandwidthCeiling returns the max plausible byte delta for one peer given
// the elapsed time since its last report, and records now as the new
// last-seen time. Unknown elapsed (first report since process start) falls
// back to bandwidthFirstReportWindow rather than allowing an unbounded value.
func bandwidthCeiling(nodeID int64, pubkey string, now time.Time) int64 {
	key := strconv.FormatInt(nodeID, 10) + "|" + pubkey
	elapsed := bandwidthFirstReportWindow
	if v, ok := lastStatsReport.Load(key); ok {
		last, _ := v.(time.Time)
		if !now.After(last) {
			// No time has passed since the last report, so there is no new
			// allowance - and the newer timestamp stays.
			return 0
		}
		elapsed = now.Sub(last)
	}
	lastStatsReport.Store(key, now)
	return int64(elapsed.Seconds() * maxLinkBytesPerSec)
}

// NodePeerStatsReport receives POST /api/node/wg/stats from the node-agent with
// per-peer WireGuard stats (last handshake epoch, rx/tx bytes, observed
// endpoint) parsed from `wg show <iface> dump`. Authenticated by the per-node
// token. Supersedes /api/node/wg/handshakes (kept live for rolling deploys).
func (h *WGBootstrapHandler) NodePeerStatsReport(w http.ResponseWriter, r *http.Request) {
	token := bearerHeaderOnly(r)
	if token == "" {
		http.Error(w, "missing node_token", http.StatusUnauthorized)
		return
	}
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	var nodeID int64
	if err := db.QueryRowContext(ctx,
		`SELECT id FROM caddy_nodes WHERE agent_token_hash IS NOT NULL AND agent_token_hash = SHA2(?, 256) LIMIT 1`,
		token).Scan(&nodeID); err != nil {
		h.Logger.Warn("node-agent token mismatch (stats)", "ip", security.ClientIP(r), "token_fp", tokenFingerprint(token))
		http.Error(w, "denied", http.StatusForbidden)
		return
	}

	var body struct {
		Stats []struct {
			Pubkey        string `json:"pubkey"`
			LastHandshake int64  `json:"last_handshake"`
			RxBytes       int64  `json:"rx_bytes"`
			TxBytes       int64  `json:"tx_bytes"`
			Endpoint      string `json:"endpoint"`
		} `json:"stats"`
		// Node is optional node-level forwarding diagnostics (added with the
		// hardened agent). Pointers so older agents that omit it stay NULL in
		// DB instead of overwriting with false negatives.
		Node *struct {
			IPForwardEnabled          *bool  `json:"ip_forward_enabled"`
			ForwardPolicyDropDetected *bool  `json:"forward_policy_drop_detected"`
			DockerRulesInstalled      *bool  `json:"docker_rules_installed"`
			FirewallBackend           string `json:"firewall_backend"`
			MTU                       int    `json:"mtu"`
			ListenPort                string `json:"listen_port"`
			LastSetupError            string `json:"last_setup_error"`
			WstunnelHealthy           *bool  `json:"wstunnel_healthy"`
			// PSKSupported gates whether this node may be served
			// preshared keys at all. Re-asserted on every report: absent
			// (old agent, rolled-back agent) means "does not support".
			PSKSupported bool `json:"psk_supported"`
			// GeoIPDBPresent gates the per-node maxmind matcher; nil (old
			// agent) leaves the column untouched so emission keeps the panel check.
			GeoIPDBPresent *bool `json:"geoip_db_present"`
		} `json:"node"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}

	// Persist node forwarding diagnostics (best-effort) so the panel can show
	// WHY a peer is provisioned-but-dead. Truncate the error to the column width.
	if n := body.Node; n != nil {
		setupErr := stripControlChars(n.LastSetupError)
		if len(setupErr) > 512 {
			setupErr = setupErr[:512]
		}
		fwBackend := ""
		if knownFirewallBackends[n.FirewallBackend] {
			fwBackend = n.FirewallBackend
		}
		_, _ = db.ExecContext(ctx,
			`UPDATE caddy_nodes
			    SET fwd_ip_forward_enabled    = ?,
			        fwd_policy_drop_detected   = ?,
			        fwd_docker_rules_installed = ?,
			        fwd_firewall_backend       = ?,
			        fwd_mtu                    = ?,
			        fwd_last_setup_error       = ?,
			        fwd_reported_at            = NOW()
			  WHERE id = ?`,
			boolPtrToNull(n.IPForwardEnabled), boolPtrToNull(n.ForwardPolicyDropDetected),
			boolPtrToNull(n.DockerRulesInstalled), nullStr(fwBackend), nullInt(n.MTU),
			nullStr(setupErr), nodeID)
		// Record wstunnel liveness + freshness so the panel can gate WSS
		// route/installer rendering. Only when the agent reported it (non-UDP).
		if n.WstunnelHealthy != nil {
			// Read prior state to detect a health TRANSITION (either direction).
			var was sql.NullBool
			_ = db.QueryRowContext(ctx,
				`SELECT tunnel_wstunnel_healthy FROM caddy_nodes WHERE id = ?`, nodeID).Scan(&was)
			_, _ = db.ExecContext(ctx,
				`UPDATE caddy_nodes
				    SET tunnel_wstunnel_healthy = ?, tunnel_wstunnel_reported_at = NOW()
				  WHERE id = ?`,
				boolPtrToNull(n.WstunnelHealthy), nodeID)
			// Resync on any health change: rising edge adds the now-eligible WSS
			// route, falling edge rebuilds without it (the route is health-gated in
			// buildNodePush, so a /load removes the now-stale /wg-tunnel route).
			// Nothing else triggers this - drift ignores infra routes.
			healthyBefore := was.Valid && was.Bool
			if *n.WstunnelHealthy != healthyBefore && h.OnWstunnelHealthy != nil {
				h.OnWstunnelHealthy(nodeID)
			}
		}
		if n.GeoIPDBPresent != nil {
			var was sql.NullBool
			_ = db.QueryRowContext(ctx,
				`SELECT geoip_db_present FROM caddy_nodes WHERE id = ?`, nodeID).Scan(&was)
			_, _ = db.ExecContext(ctx,
				`UPDATE caddy_nodes SET geoip_db_present = ? WHERE id = ?`,
				boolPtrToNull(n.GeoIPDBPresent), nodeID)
			// Geo matchers are gated on this flag; resync on change so they land
			// (or drop) now instead of waiting for the next unrelated push.
			if (!was.Valid || was.Bool != *n.GeoIPDBPresent) && h.OnWstunnelHealthy != nil {
				h.OnWstunnelHealthy(nodeID)
			}
		}
	}

	// PSK capability is re-asserted on every report, never remembered: an
	// agent that does not declare it does not have it. A node rolled back to
	// a pre-PSK agent silently ignores the preshared_key field, so leaving the
	// flag at 1 would kill every PSK peer on it with no signal anywhere.
	// Best-effort here: this report serves no peer set, and the pull re-asserts
	// the same capability before it reads the flag back.
	_ = h.setPSKCapability(ctx, db, r, nodeID, body.Node != nil && body.Node.PSKSupported)

	// Batch-load each peer's id + previous raw counters so we can compute
	// reset-safe deltas (wg counters zero on rekey/restart) without an N+1
	// SELECT inside the loop.
	type prevRow struct {
		id             int64
		prevRx, prevTx int64
	}
	now := time.Now()
	prev := map[string]prevRow{}
	if rows, err := db.QueryContext(ctx,
		`SELECT pubkey, id, prev_rx_bytes, prev_tx_bytes FROM customer_wg_peer WHERE node_id = ? AND pubkey IS NOT NULL`,
		nodeID); err == nil {
		for rows.Next() {
			var pk string
			var pr prevRow
			if rows.Scan(&pk, &pr.id, &pr.prevRx, &pr.prevTx) == nil {
				prev[pk] = pr
			}
		}
		rows.Close()
	}

	// One accounting pass per peer: a repeated key would reuse the same
	// counter baseline and add its delta again.
	seen := make(map[string]bool, len(body.Stats))
	for _, s := range body.Stats {
		if seen[s.Pubkey] {
			continue
		}
		seen[s.Pubkey] = true
		// pubkey is base64 of a 32-byte key (44 chars). The agent now reports
		// EVERY configured peer including never-handshook ones (epoch 0) so the
		// panel can show "provisioned but never connected"; we still must NOT
		// clobber a good last_handshake with 0 - see the COALESCE-style guard.
		if len(s.Pubkey) != 44 {
			continue
		}
		ep := sql.NullString{String: s.Endpoint, Valid: s.Endpoint != ""}
		// Reset-safe delta: a counter that went backwards means wg reset it
		// (rekey/restart), so the new raw value IS the delta since last report.
		pr, known := prev[s.Pubkey]
		var rxDelta, txDelta int64
		if known {
			if s.RxBytes >= pr.prevRx {
				rxDelta = s.RxBytes - pr.prevRx
			} else {
				rxDelta = s.RxBytes
			}
			if s.TxBytes >= pr.prevTx {
				txDelta = s.TxBytes - pr.prevTx
			} else {
				txDelta = s.TxBytes
			}
		}
		// NODE_WG-02: clamp both deltas to what's physically plausible over the
		// elapsed time since this node+peer last reported, so a compromised or
		// buggy agent can't inflate cumulative_*_bytes (billing/metering) with
		// one implausible report.
		ceiling := bandwidthCeiling(nodeID, s.Pubkey, now)
		if rxDelta > ceiling {
			h.Logger.Warn("wg stats: rx delta exceeds plausible ceiling, clamping",
				"node_id", nodeID, "delta", rxDelta, "ceiling", ceiling)
			rxDelta = ceiling
		}
		if txDelta > ceiling {
			h.Logger.Warn("wg stats: tx delta exceeds plausible ceiling, clamping",
				"node_id", nodeID, "delta", txDelta, "ceiling", ceiling)
			txDelta = ceiling
		}
		// Keep handshake columns NULL-safe: when epoch is 0 (never connected)
		// pass NULL so the SET ... = COALESCE(?, existing) preserves any prior
		// good value while still recording bytes/endpoint for diagnostics.
		// The timestamp is computed here, not with FROM_UNIXTIME, which SQLite
		// does not have.
		var hsEpoch, hsTime any
		if s.LastHandshake > 0 {
			hsEpoch = s.LastHandshake
			hsTime = time.Unix(s.LastHandshake, 0).UTC()
		}
		if _, err := db.ExecContext(ctx,
			`UPDATE customer_wg_peer
			    SET last_handshake_epoch = COALESCE(?, last_handshake_epoch),
			        last_handshake_at    = COALESCE(?, last_handshake_at),
			        rx_bytes             = ?,
			        tx_bytes             = ?,
			        cumulative_rx_bytes  = cumulative_rx_bytes + ?,
			        cumulative_tx_bytes  = cumulative_tx_bytes + ?,
			        prev_rx_bytes        = ?,
			        prev_tx_bytes        = ?,
			        endpoint             = ?
			  WHERE node_id = ? AND pubkey = ?`,
			hsEpoch, hsTime, s.RxBytes, s.TxBytes,
			rxDelta, txDelta, s.RxBytes, s.TxBytes, ep, nodeID, s.Pubkey); err != nil {
			h.Logger.Error("wg stats: peer counter update failed",
				"node_id", nodeID, "err", err)
			continue
		}
		// Record a usage sample only when there was traffic, for history graphs.
		if known && (rxDelta > 0 || txDelta > 0) {
			_, _ = db.ExecContext(ctx,
				`INSERT INTO customer_wg_peer_usage_sample (peer_id, node_id, rx_delta, tx_delta) VALUES (?, ?, ?, ?)`,
				pr.id, nodeID, rxDelta, txDelta)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// setPSKCapability stores the capability the agent just re-asserted and makes
// the 1->0 edge loud. Losing support is an outage that nothing can repair
// server-side: peers whose .conf already carries a PSK stay down until the
// customer re-downloads it, so the operator has to learn about it here.
// Refusing the downgrade would not help - an agent that ignores preshared_key
// breaks those peers either way, just without a trace.
// Returns an error only when the stored flag may not match what the agent
// declared, so callers that are about to act on it can refuse.
func (h *WGBootstrapHandler) setPSKCapability(ctx context.Context, db *sql.DB, r *http.Request, nodeID int64, supported bool) error {
	var was bool
	if err := db.QueryRowContext(ctx,
		`SELECT agent_psk FROM caddy_nodes WHERE id = ?`, nodeID).Scan(&was); err != nil {
		return err
	}
	if was == supported {
		return nil
	}
	if _, err := db.ExecContext(ctx,
		`UPDATE caddy_nodes SET agent_psk = ? WHERE id = ?`, supported, nodeID); err != nil {
		return err
	}
	if supported {
		return nil
	}
	var affected int
	_ = db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM customer_wg_peer WHERE node_id = ? AND psk_enc IS NOT NULL`,
		nodeID).Scan(&affected)
	if h.Logger != nil {
		h.Logger.Warn("node-agent no longer supports preshared keys; PSK peers on this node are down until their configs are re-downloaded",
			"node_id", nodeID, "psk_peers", affected)
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		ActorType: audit.ActorSystem,
		Action:    "node.psk_capability_lost",
		Entity:    "node",
		EntityID:  strconv.FormatInt(nodeID, 10),
		Meta:      map[string]any{"psk_peers": affected},
	})
	return nil
}

// publicBaseURL returns the panel's external base URL. When appURL is
// configured by the operator it is always preferred - request headers
// (Host, X-Forwarded-Host) are attacker-controlled and MUST NOT be
// trusted for security-sensitive URLs such as InstallCommand.
func publicBaseURL(r *http.Request, appURL string) string {
	if appURL != "" {
		if u, err := url.Parse(appURL); err == nil && u.Host != "" {
			return strings.TrimRight(appURL, "/")
		}
	}
	scheme := "https"
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
		if r.Header.Get("X-Forwarded-Proto") == "http" || r.Header.Get("X-Forwarded-Proto") == "" {
			scheme = "http"
		}
	}
	// Never trust X-Forwarded-Host when AppURL is absent - fall back to r.Host only.
	return scheme + "://" + r.Host
}

// wgRemoveBlock tears an installed tunnel down; shared by the stub and the
// installer so `remove` works without a token.
const wgRemoveBlock = `# Removal mode: "curl -fsSL .../api/wg/install.sh | sudo bash -s -- remove" tears the
# tunnel down (WG + wstunnel sidecar + conf) so a stale conf can't hang the
# rerun. No token needed; reinstall with a FRESH token afterwards.
case "${1:-}" in
  remove|uninstall|--remove|--uninstall)
    echo "Removing hostyt tunnel…"
    systemctl disable --now wg-quick@hostyt 2>/dev/null || true
    # Hosts without systemd: boot hook and background loops.
    for d in /proc/[0-9]*; do
      tr '\0' ' ' 2>/dev/null <"$d/cmdline" | grep -qE '/usr/local/sbin/hostyt-(wstunnel|dns-loop) ' || continue
      p=${d#/proc/}
      # Children are listed first but killed last, so the loop cannot respawn them.
      kids=$(grep -l "^PPid:[[:space:]]*$p\$" /proc/[0-9]*/status 2>/dev/null | cut -d/ -f3 || true)
      kill "$p" $kids 2>/dev/null || true
    done
    rm -f /var/run/hostyt-wstunnel.pid /var/run/hostyt-dns-loop.pid
    rm -f /etc/local.d/hostyt.start /usr/local/sbin/hostyt-boot /usr/local/sbin/hostyt-wstunnel /usr/local/sbin/hostyt-dns-loop
    if grep -q hostyt-boot /etc/rc.local 2>/dev/null; then
      T=$(mktemp); rc=0; grep -v hostyt-boot /etc/rc.local > "$T" || rc=$?
      [ "$rc" -gt 1 ] || cat "$T" > /etc/rc.local; rm -f "$T"
    fi
    systemctl disable --now hostyt-wstunnel.service 2>/dev/null || true
    systemctl disable --now hostyt-dns-sync.timer 2>/dev/null || true
    rm -f /etc/systemd/system/hostyt-wstunnel.service /etc/systemd/system/hostyt-dns-sync.service /etc/systemd/system/hostyt-dns-sync.timer
    rm -f /etc/dnsmasq.d/hostyt-tunnel.conf /usr/local/bin/hostyt-dns-sync
    rm -rf /etc/hostyt-dns
    rm -f /etc/systemd/system/dnsmasq.service.d/hostyt.conf
    systemctl daemon-reload 2>/dev/null || true
    systemctl restart dnsmasq 2>/dev/null || rc-service dnsmasq restart 2>/dev/null || service dnsmasq restart 2>/dev/null || true
    wg-quick down hostyt 2>/dev/null || true
    rm -f /etc/wireguard/hostyt.conf
    echo "Removed. Reinstall with a fresh installer URL from the panel."
    exit 0
    ;;
esac
`

// renderInstallStub is served when install.sh is fetched without a token. It
// reads the token from the terminal (or --token-file) and fetches the real
// installer with it in a header fed on stdin, so it never appears in argv.
func renderInstallStub(baseURL string) string {
	return `#!/usr/bin/env bash
set -euo pipefail
` + wgRemoveBlock + `
TOKEN=""
if [ "${1:-}" = "--token-file" ] && [ -n "${2:-}" ]; then
  TOKEN=$(tr -d '[:space:]' < "$2")
  shift 2
elif { exec 3</dev/tty; } 2>/dev/null; then
  # stdin is this script (curl | bash), so prompt on the terminal itself.
  read -rsp "Tunnel bootstrap token (from the panel): " TOKEN <&3 || true
  echo >&2
  exec 3<&-
fi
case "$TOKEN" in
  ""|*[!0-9a-f]*) echo "missing or malformed bootstrap token (run on a terminal, or pass --token-file FILE)" >&2; exit 1 ;;
esac
umask 077
INSTALLER=$(mktemp)
trap 'rm -f "$INSTALLER"' EXIT
if ! curl -fsSL -o "$INSTALLER" -K - "` + baseURL + `/api/wg/install.sh" <<<"header = \"Authorization: Bearer $TOKEN\""; then
  echo "The panel refused the token (expired, consumed or mistyped)." >&2
  exit 1
fi
bash "$INSTALLER" "$@"
`
}

// renderInstallScript returns the bash one-liner installer body. The
// script is intentionally small and dependency-light so it runs on any
// modern Linux. Currently Linux-only; we surface a friendly message on
// non-Linux platforms.
func renderInstallScript(baseURL, token string, tr installTransport) string {
	// The token rides in a header fed to curl on stdin, never the URL or argv.
	confURL := baseURL + "/api/wg/bootstrap"

	// wstunnel fallback block - injected when mode is "wss" or "auto".
	// Version + per-arch checksums are PINNED: this script runs as root, so an
	// unpinned "latest" download is remote root code-exec on every customer host.
	wstFallback := ""
	if tr.WssURL != "" {
		lp := strconv.Itoa(tr.ListenPort)
		wstFallback = `
# wstunnel_install switches the WG endpoint to WebSocket-over-TLS when UDP is blocked.
wstunnel_install() {
  echo "[wstunnel] UDP blocked - switching to WebSocket transport..."
  WST_VER="` + wstunnelVersion + `"
  ARCH=$(uname -m)
  case "$ARCH" in
    x86_64|amd64)   WST_ASSET="wstunnel_${WST_VER}_linux_amd64.tar.gz"; WST_SHA="` + wstunnelSHA256["amd64"] + `" ;;
    aarch64|arm64)  WST_ASSET="wstunnel_${WST_VER}_linux_arm64.tar.gz"; WST_SHA="` + wstunnelSHA256["arm64"] + `" ;;
    armv7l|armv7)   WST_ASSET="wstunnel_${WST_VER}_linux_armv7.tar.gz"; WST_SHA="` + wstunnelSHA256["armv7"] + `" ;;
    *) echo "wstunnel: unsupported arch $ARCH"; return 1 ;;
  esac
  WST_URL="https://github.com/erebe/wstunnel/releases/download/v${WST_VER}/${WST_ASSET}"
  WST_TMP=$(mktemp -d)
  echo "[wstunnel] Downloading pinned v${WST_VER} (${WST_ASSET})..."
  curl -fsSL -o "${WST_TMP}/wst.tgz" "$WST_URL" || { echo "wstunnel download failed"; rm -rf "$WST_TMP"; return 1; }
  # Refuse to install a binary whose hash does not match the pinned release.
  if ! echo "${WST_SHA}  ${WST_TMP}/wst.tgz" | sha256sum -c - >/dev/null 2>&1; then
    echo "wstunnel: checksum MISMATCH - refusing to install (possible tampering)."
    rm -rf "$WST_TMP"; return 1
  fi
  tar -xzf "${WST_TMP}/wst.tgz" -C "$WST_TMP" || { echo "wstunnel extract failed"; rm -rf "$WST_TMP"; return 1; }
  WST_BIN=$(find "$WST_TMP" -type f -name wstunnel | head -n1)
  [ -n "$WST_BIN" ] || { echo "wstunnel binary not found in archive"; rm -rf "$WST_TMP"; return 1; }
  install -m 755 "$WST_BIN" /usr/local/bin/wstunnel
  rm -rf "$WST_TMP"

  # Redirect WG endpoint to local wstunnel client (listens on UDP:51822).
  sed -i 's|^Endpoint = .*|Endpoint = 127.0.0.1:51822|' /etc/wireguard/${IFACE}.conf

  # Systemd unit keeps wstunnel client alive; forwards UDP:51822 → wss node.
  # -P wg-tunnel: client ignores the URL path; without it it upgrades on /v1/events
  # which misses Caddy's /wg-tunnel* route. Prefix -> upgrade path /wg-tunnel/events.
  # Quoted delimiter: no shell expansion in the body (host is also validated).
  if ! have_systemd; then
    mkdir -p /usr/local/sbin
    cat >/usr/local/sbin/hostyt-wstunnel <<'WSTRUN'
#!/bin/sh
while :; do
  /usr/local/bin/wstunnel client --http-upgrade-path-prefix wg-tunnel -L 'udp://51822:127.0.0.1:` + lp + `' ` + tr.WssURL + `
  sleep 5
done
WSTRUN
    chmod 755 /usr/local/sbin/hostyt-wstunnel
    boot_install || echo "WARN: boot start not configured."
    /usr/local/sbin/hostyt-boot wstunnel
    echo "[wstunnel] WebSocket client started (` + tr.WssURL + `)."
    return 0
  fi
  cat >/etc/systemd/system/hostyt-wstunnel.service <<'WSTUNIT'
[Unit]
Description=Hostyt WG tunnel WebSocket transport
After=network.target
Wants=network.target

[Service]
ExecStart=/usr/local/bin/wstunnel client --http-upgrade-path-prefix wg-tunnel -L 'udp://51822:127.0.0.1:` + lp + `' ` + tr.WssURL + `
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
WSTUNIT
  systemctl daemon-reload
  systemctl enable --now hostyt-wstunnel.service
  echo "[wstunnel] WebSocket client started (` + tr.WssURL + `)."
}
`
	}

	// Logic that runs after first WG bring-up; only in "auto" mode.
	wstAutoBlock := ""
	if tr.Mode == "auto" {
		wstAutoBlock = `
# Auto-detect: if UDP handshake failed, fall back to wstunnel WebSocket transport.
if ! health_check 2>/dev/null; then
  wg-quick down ${IFACE} 2>/dev/null || true
  if wstunnel_install; then
    wg-quick up ${IFACE}
  else
    echo "wstunnel install failed; tunnel remains down."
    exit 1
  fi
fi
`
	}

	// Force-wss: skip UDP entirely, set up wstunnel before bringing WG up.
	wstForceBlock := ""
	if tr.Mode == "wss" {
		wstForceBlock = `
echo "[2b/4] Setting up WebSocket transport (forced)..."
wstunnel_install || { echo "wstunnel install failed"; exit 1; }
`
	}

	// Rerun repair: if the existing conf already uses the local wstunnel client
	// but the sidecar is gone/stopped, reinstall it - else WG never comes up.
	wstRepairBlock := ""
	if tr.WssURL != "" {
		wstRepairBlock = `
  if grep -q '127.0.0.1:51822' /etc/wireguard/${IFACE}.conf 2>/dev/null; then
    if [ ! -x /usr/local/bin/wstunnel ] || ! { systemctl is-active --quiet hostyt-wstunnel.service || grep -q hostyt-wstunnel "/proc/$(cat /var/run/hostyt-wstunnel.pid)/cmdline"; } 2>/dev/null; then
      echo "WSS sidecar missing or stopped - reinstalling wstunnel before bringing tunnel up…"
      wstunnel_install || echo "wstunnel repair failed (tunnel may stay down)."
    fi
  fi
`
	}

	return `#!/usr/bin/env bash
set -euo pipefail

if [ "$(uname -s)" != "Linux" ]; then
  echo "hostyt-tunnel installer: only Linux is supported by this script."
  echo "On macOS/Windows download the .conf from the panel's tunnel page."
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-running with sudo (needs root for wireguard + systemd)."
  exec sudo -E bash "$0" "$@"
fi

` + wgRemoveBlock + `
echo "[1/4] Installing wireguard-tools…"
if command -v apt >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard-tools curl tar
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q wireguard-tools curl tar
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q wireguard-tools curl tar
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache wireguard-tools curl tar
else
  echo "Unsupported package manager. Install wireguard-tools manually, then re-run."
  exit 1
fi

IFACE=hostyt

have_systemd() { [ -d /run/systemd/system ]; }

# boot_install: without systemd, one script brings everything back after a
# reboot. It is safe to run twice.
boot_install() {
  mkdir -p /usr/local/sbin
  cat >/usr/local/sbin/hostyt-boot <<'BOOTEOF'
#!/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
run_once() {
  [ -x "$1" ] || return 0
  grep -q "${1##*/}" "/proc/$(cat "/var/run/${1##*/}.pid" 2>/dev/null)/cmdline" 2>/dev/null && return 0
  nohup "$1" </dev/null >/dev/null 2>&1 &
  echo $! > "/var/run/${1##*/}.pid"
}
run_once /usr/local/sbin/hostyt-wstunnel
[ "${1:-}" = wstunnel ] && exit 0
# Network or DNS may not be ready this early; a failed "up" is never retried
# by anything else.
for i in 1 2 3 4 5 6; do
  wg show hostyt >/dev/null 2>&1 && break
  wg-quick up hostyt && break
  sleep 10
done
if [ -f /etc/dnsmasq.d/hostyt-tunnel.conf ]; then
  rc-service dnsmasq restart 2>/dev/null || service dnsmasq restart 2>/dev/null
fi
run_once /usr/local/sbin/hostyt-dns-loop
BOOTEOF
  chmod 755 /usr/local/sbin/hostyt-boot

  if command -v rc-update >/dev/null 2>&1; then
    mkdir -p /etc/local.d
    printf '#!/bin/sh\n/usr/local/sbin/hostyt-boot\n' >/etc/local.d/hostyt.start
    chmod 755 /etc/local.d/hostyt.start
    rc-update add local default && return 0
  fi
  [ -x /etc/rc.local ] || echo "WARN: using /etc/rc.local, which this system may not run - reboot once and check the panel."
  rc_local_add
}

# rc_local_add puts the call before a trailing "exit 0".
rc_local_add() {
  [ -f /etc/rc.local ] || printf '#!/bin/sh\n' >/etc/rc.local
  if [ ! -x /etc/rc.local ] && grep -qvE '^[[:space:]]*(#|exit 0|$)' /etc/rc.local; then
    echo "WARN: /etc/rc.local is disabled but has commands - add /usr/local/sbin/hostyt-boot to your boot yourself."
    return 1
  fi
  chmod 755 /etc/rc.local
  grep -q hostyt-boot /etc/rc.local && return 0
  T=$(mktemp) || return 1
  awk '/^exit 0/ && !d { print "/usr/local/sbin/hostyt-boot || true"; d=1 } { print } END { if (!d) print "/usr/local/sbin/hostyt-boot || true" }' /etc/rc.local >"$T" || return 1
  cat "$T" >/etc/rc.local || return 1
  rm -f "$T"
}

# enable_tunnel starts the tunnel now and on every boot.
enable_tunnel() {
  if have_systemd; then
    systemctl enable --now wg-quick@${IFACE}.service
    return
  fi
  boot_install || echo "WARN: boot start not configured - the tunnel will not survive a reboot."
  /usr/local/sbin/hostyt-boot
}

# health_check validates the tunnel is actually working and prints a CLEAR
# pass/fail with actionable reasons. Used after first install AND on rerun.
health_check() {
  echo "[health] Checking tunnel…"
  if ! wg show "$IFACE" >/dev/null 2>&1; then
    echo "  FAIL: interface $IFACE is not up."
    echo "        - kernel WireGuard module may be missing (try: modprobe wireguard)"
    echo "        - check: journalctl -u wg-quick@${IFACE} --no-pager | tail -n 30"
    return 1
  fi
  echo "  OK: interface $IFACE is up."
  # Gateway = the peer AllowedIPs (node gateway). Needed to actively kick traffic.
  GW=$(awk -F'= *' '/^AllowedIPs/ { split($2, a, "/"); print a[1]; exit }' /etc/wireguard/${IFACE}.conf 2>/dev/null)
  # WireGuard stays silent until the first outbound packet (or a keepalive up
  # to 25s away), so polling passively false-fails a healthy fresh tunnel. Kick
  # traffic to trigger the handshake, then re-kick each second while polling.
  GW_PINGABLE=0
  HS=0
  AGE=999999
  # Record probe start: only a handshake at/after START proves the tunnel is
  # live NOW. A pre-existing handshake (e.g. 60s old) could otherwise pass a
  # tunnel that died just before this check.
  START=$(date +%s 2>/dev/null || echo 0)
  FRESH=0
  for _ in $(seq 1 20); do
    if [ -n "$GW" ] && command -v ping >/dev/null 2>&1; then
      ping -c1 -W2 "$GW" >/dev/null 2>&1 && GW_PINGABLE=1
    fi
    HS=$(wg show "$IFACE" latest-handshakes 2>/dev/null | awk '{ if ($2+0 > 0) print $2 }' | sort -nr | head -n1)
    [ -z "$HS" ] && HS=0
    if [ "$HS" -gt 0 ] 2>/dev/null; then
      NOW=$(date +%s 2>/dev/null || echo 0)
      if [ "$NOW" -gt 0 ] 2>/dev/null && [ "$START" -gt 0 ] 2>/dev/null; then
        AGE=$((NOW - HS))
        # Require a handshake that happened during THIS probe (HS >= START).
        if [ "$HS" -ge "$START" ] 2>/dev/null; then FRESH=1; break; fi
      else
        AGE=0 # no clock available; accept handshake presence
        FRESH=1
        break
      fi
    fi
    sleep 1
  done
  if [ "$FRESH" = 1 ] 2>/dev/null; then
    echo "  OK: fresh handshake (${AGE}s ago)."
  else
    echo "  FAIL: no fresh handshake within 20s - the tunnel is not passing traffic."
    echo "        Most common causes:"
    echo "        - outbound UDP to the node endpoint is blocked (cloud security group / firewall)."
    echo "          Allow UDP egress to the Endpoint shown in /etc/wireguard/${IFACE}.conf."
    echo "        - kernel WireGuard module missing (try: modprobe wireguard; apt/dnf install wireguard)."
    echo "        - MTU/PMTU blackhole on this network (the .conf already sets MTU 1420 + MSS clamp)."
    return 1
  fi
  if [ "$GW_PINGABLE" = 1 ]; then
    echo "  OK: gateway $GW reachable over the tunnel."
  elif [ -n "$GW" ]; then
    # Non-fatal: many gateways drop ICMP; handshake already proves the path.
    echo "  WARN: gateway $GW did not answer ICMP (often filtered) - tunnel still up."
  fi
  echo "[health] PASS - tunnel is healthy."
  return 0
}

# docker_dns_install: dnsmasq on the WG IP answers container names so panel
# routes can use them as backends. Best-effort; tunnel works without it.
docker_dns_install() {
  WG_IP=$(awk -F'= *' '/^Address/ { split($2, a, "/"); print a[1]; exit }' /etc/wireguard/${IFACE}.conf 2>/dev/null)
  case "$WG_IP" in
    ''|*[!0-9.]*) echo "[dns] no IPv4 WG address found, skipping container DNS."; return 0 ;;
  esac
  echo "[dns] Setting up container DNS on ${WG_IP}:53…"
  if ! command -v dnsmasq >/dev/null 2>&1; then
    if command -v apt >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y -qq dnsmasq
    elif command -v dnf >/dev/null 2>&1; then dnf install -y -q dnsmasq
    elif command -v yum >/dev/null 2>&1; then yum install -y -q dnsmasq
    elif command -v apk >/dev/null 2>&1; then apk add --no-cache dnsmasq
    else echo "[dns] no package manager for dnsmasq, skipping."; return 0; fi
  fi
  mkdir -p /etc/hostyt-dns
  touch /etc/hostyt-dns/hosts
  # Bind ONLY the WG IP so we never fight systemd-resolved/local resolvers.
  # bind-dynamic survives dnsmasq starting before the tunnel, but dnsmasq
  # refuses to mix it with a bind-interfaces set elsewhere.
  mkdir -p /etc/dnsmasq.d
  rm -f /etc/dnsmasq.d/hostyt-tunnel.conf
  BIND=bind-dynamic
  grep -rqs '^bind-interfaces' /etc/dnsmasq.conf /etc/dnsmasq.d && BIND=bind-interfaces
  cat >/etc/dnsmasq.d/hostyt-tunnel.conf <<DNSCONF
listen-address=${WG_IP}
${BIND}
addn-hosts=/etc/hostyt-dns/hosts
DNSCONF
  # Sync script: container names + compose aliases -> WG IP. Container IPs
  # are NOT used (node routes only the peer /32); backend port must be
  # published on the peer host. SIGHUP dnsmasq only on change.
  cat >/usr/local/bin/hostyt-dns-sync <<'SYNCEOF'
#!/usr/bin/env bash
set -u
WG_IP="$1"
OUT=/etc/hostyt-dns/hosts
# Work files live in a private directory beside OUT: root-only, and the final
# mv is a same-filesystem rename. A guessable name in the shared /tmp let any
# local user plant the file that became the hosts list.
WORK=$(mktemp -d "${OUT%/*}/.sync.XXXXXX") || exit 1
trap 'rm -rf -- "$WORK"' EXIT
: > "$WORK/hosts"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  for id in $(docker ps -q); do
    names=$(docker inspect --format '{{slice .Name 1}} {{range .NetworkSettings.Networks}}{{range .Aliases}}{{.}} {{end}}{{end}}' "$id" 2>/dev/null) || continue
    for n in $names; do
      echo "$WG_IP $n" >> "$WORK/hosts"
    done
  done
fi
sort -u "$WORK/hosts" > "$WORK/sorted" || exit 1
chmod 644 "$WORK/sorted"
if [ -L "$OUT" ] || ! cmp -s "$WORK/sorted" "$OUT" 2>/dev/null; then
  mv -f "$WORK/sorted" "$OUT" || exit 1
  pkill -HUP dnsmasq 2>/dev/null || true
fi
exit 0
SYNCEOF
  chmod 755 /usr/local/bin/hostyt-dns-sync
  if have_systemd; then
  cat >/etc/systemd/system/hostyt-dns-sync.service <<SVCEOF
[Unit]
Description=Hostyt container DNS sync
[Service]
Type=oneshot
ExecStart=/usr/local/bin/hostyt-dns-sync ${WG_IP}
SVCEOF
  cat >/etc/systemd/system/hostyt-dns-sync.timer <<'TIMEREOF'
[Unit]
Description=Hostyt container DNS sync timer
[Timer]
OnBootSec=30
OnUnitActiveSec=15
[Install]
WantedBy=timers.target
TIMEREOF
  # With bind-interfaces (EL9) dnsmasq fails until the tunnel is up: retry.
  mkdir -p /etc/systemd/system/dnsmasq.service.d
  cat >/etc/systemd/system/dnsmasq.service.d/hostyt.conf <<DROPEOF
[Service]
Restart=on-failure
RestartSec=5
DROPEOF
  systemctl daemon-reload
  /usr/local/bin/hostyt-dns-sync "$WG_IP" || true
  systemctl enable --now hostyt-dns-sync.timer 2>/dev/null || true
  else
    mkdir -p /usr/local/sbin
    cat >/usr/local/sbin/hostyt-dns-loop <<LOOPEOF
#!/bin/sh
while :; do /usr/local/bin/hostyt-dns-sync ${WG_IP}; sleep 15; done
LOOPEOF
    chmod 755 /usr/local/sbin/hostyt-dns-loop
    /usr/local/bin/hostyt-dns-sync "$WG_IP" || true
  fi
  systemctl enable dnsmasq 2>/dev/null || true
  systemctl restart dnsmasq 2>/dev/null || rc-service dnsmasq restart 2>/dev/null || service dnsmasq restart 2>/dev/null || true
  have_systemd || { boot_install || echo "WARN: boot start not configured."; /usr/local/sbin/hostyt-boot; }
  if { have_systemd && systemctl is-active --quiet dnsmasq; } || { ! have_systemd && pidof dnsmasq >/dev/null 2>&1; }; then
    echo "[dns] OK: container DNS live on ${WG_IP}:53 - use container names as backend hosts in the panel."
    echo "[dns] NOTE: names resolve to this peer; the backend PORT must be published on the host (ports: in compose). For 8080:80 use port 8080."
  else
    echo "[dns] WARN: dnsmasq not active; container names won't resolve (check: journalctl -u dnsmasq)."
  fi
}
` + wstFallback + `
echo "[2/4] Fetching tunnel config…"
mkdir -p /etc/wireguard

# Rerun safety: the bootstrap token is single-shot, so on a rerun we must NOT
# refetch it (that would 403). Instead VALIDATE local service state and repair
# (restart + health check) rather than blindly declaring success.
if [ -f /etc/wireguard/${IFACE}.conf ]; then
  echo "/etc/wireguard/${IFACE}.conf already exists - validating existing tunnel (token is single-shot, not refetching)."
` + wstRepairBlock + `  enable_tunnel || wg-quick up ${IFACE} 2>/dev/null || true
  if health_check; then
    docker_dns_install
    echo "Tunnel already provisioned and healthy. Nothing to do."
    exit 0
  fi
  echo "Existing tunnel is unhealthy - attempting restart…"
  systemctl restart wg-quick@${IFACE}.service 2>/dev/null || { wg-quick down ${IFACE} 2>/dev/null || true; wg-quick up ${IFACE} 2>/dev/null || true; }
  if health_check; then
    docker_dns_install
    echo "Tunnel repaired."
    exit 0
  fi
  echo "Tunnel still unhealthy after restart. See the FAIL reasons above."
  echo "If credentials are stale, ask the operator to rotate the key in /admin/tunnels, then:"
  echo "  curl -fsSL ` + baseURL + `/api/wg/install.sh | sudo bash -s -- remove"
  echo "and re-run a fresh installer URL."
  exit 1
fi

TMP="$(mktemp)"
HTTP=$(curl -fsSL -o "$TMP" -w "%{http_code}" -K - "` + confURL + `" <<<'header = "Authorization: Bearer ` + token + `"' || true)
if [ "$HTTP" = "403" ]; then
  echo "Bootstrap token rejected (HTTP 403)."
  echo "Likely cause: already consumed (single-shot) OR expired (TTL 1h)."
  echo "Ask the operator to create a fresh tunnel in /admin/tunnels and re-run a new install URL."
  rm -f "$TMP"
  exit 1
fi
if [ "$HTTP" != "200" ]; then
  echo "Bootstrap failed (HTTP $HTTP). Token may be expired or panel unreachable."
  rm -f "$TMP"
  exit 1
fi
install -m 600 "$TMP" /etc/wireguard/${IFACE}.conf
rm -f "$TMP"

echo "[3/4] Bringing tunnel up…"
` + wstForceBlock + `enable_tunnel
` + wstAutoBlock + `
echo "[4/4] Verifying tunnel health…"
if health_check; then HC=0; else HC=1; fi
[ "$HC" = 0 ] && docker_dns_install
wg show ${IFACE} | sed 's/^/  /'
if [ "$HC" = 0 ]; then
  STATUS_LINE="✓ Hostyt tunnel installed and healthy."
else
  STATUS_LINE="⚠ Hostyt tunnel installed but the health check FAILED (see reasons above). It will not pass traffic until the cause is fixed."
fi

cat <<EOF

${STATUS_LINE}

To check status later:    sudo wg show ${IFACE}
To restart:               sudo wg-quick down ${IFACE}; sudo wg-quick up ${IFACE}
To remove:                curl -fsSL ` + baseURL + `/api/wg/install.sh | sudo bash -s -- remove

EOF
# Non-zero exit so 'curl ... | bash' surfaces a failed install to the caller.
exit $HC
`
}

// knownFirewallBackends is the allowlist for fwd_firewall_backend.
// A rogue node reporting an unknown string gets NULL stored instead.
var knownFirewallBackends = map[string]bool{
	"nft": true, "iptables-legacy": true, "iptables-nft": true,
	"firewalld": true, "ufw": true, "none": true,
}

// stripControlChars removes ASCII control characters (< 0x20 except tab, and
// DEL 0x7f) from s. html/template prevents XSS but stored control chars can
// corrupt log viewers and terminal emulators that render the admin UI.
func stripControlChars(s string) string {
	b := strings.Builder{}
	b.Grow(len(s))
	for _, r := range s {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// boolPtrToNull maps an optional bool to a NULL-able 0/1 for MariaDB TINYINT,
// so an absent diagnostic field stays NULL ("unknown") rather than false.
func boolPtrToNull(b *bool) any {
	if b == nil {
		return nil
	}
	if *b {
		return 1
	}
	return 0
}

// nullStr returns nil for empty strings so they store as SQL NULL.
func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// nullInt returns nil for non-positive ints so they store as SQL NULL.
func nullInt(n int) any {
	if n <= 0 {
		return nil
	}
	return n
}

// tokenFingerprint gives a short hash for log correlation; no token bytes
// reach the log.
func tokenFingerprint(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:6])
}

func jsonEsc(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return r.Replace(s)
}
