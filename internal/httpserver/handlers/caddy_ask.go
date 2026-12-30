package handlers

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/obs"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

// AskHandler implements Caddy On-Demand TLS authorization.
//
// Caddy hits this before issuing a cert for a domain it has never seen.
// The panel, verified routes and configured WSS hosts can receive certificates.
//
// The per-IP budget limits uncached lookups for unknown names.
type AskHandler struct {
	DB          func() *sql.DB
	RDB         *redis.Client
	Logger      *slog.Logger
	Metrics     *obs.Metrics
	PerIPPerMin int    // requests per IP per minute; 0 disables
	PanelDomain string // panel's own APP_URL host; always allowed (first-run cert)

	fallbackMu sync.Mutex
	fallback   *askSnapshot
}

type askSnapshot struct {
	db      *sql.DB
	names   map[string]bool
	until   time.Time
	err     error
	loading chan struct{}
}

var errAskLimited = errors.New("ask rate limited")

func (h *AskHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domain == "" {
		http.Error(w, "missing domain", http.StatusBadRequest)
		return
	}

	// Strip trailing dot and validate shape cheaply.
	domain = strings.TrimSuffix(domain, ".")
	if len(domain) > 253 || !strings.Contains(domain, ".") {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}

	// Panel's own domain: always allowed. On a clean install the panel host is
	// only in caddy_nodes, not routes, so the DB lookup below would deny it and
	// Caddy could never provision the panel's own cert (chicken-and-egg). This
	// is the operator-configured APP_URL host, not attacker-controlled input.
	if h.PanelDomain != "" && domain == h.PanelDomain {
		h.Metrics.AskDecision("allow")
		w.WriteHeader(http.StatusOK)
		return
	}

	db := h.DB()
	if db == nil {
		h.Metrics.AskDecision("deny")
		http.Error(w, "denied", http.StatusForbidden)
		return
	}

	// Redis decision cache. Caddy re-asks for the same domain across handshakes
	// and scanners hammer unknown domains, so caching the allow/deny verdict
	// removes almost all DB load from this hot path. Allow is cached longer;
	// deny short so a freshly-created route isn't blocked for long.
	decKey := "hpg:ask:dec:" + domain
	if h.RDB != nil {
		rctx, cancel := context.WithTimeout(r.Context(), 150*time.Millisecond)
		v, err := h.RDB.Get(rctx, decKey).Result()
		cancel()
		switch {
		case err == nil && v == "1":
			h.Metrics.AskDecision("allow")
			w.WriteHeader(http.StatusOK)
			return
		case err == nil && v == "0":
			h.Metrics.AskDecision("deny")
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
	}

	// Cold path (first issuance only). 200ms falsely denied legit domains on a
	// slow/large-table lookup, which Caddy treats as "no cert" - site down.
	ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
	defer cancel()

	allowed, err := h.domainAllowed(ctx, db, domain, security.ClientIP(r))
	if errors.Is(err, errAskLimited) {
		h.Metrics.AskDecision("rate_limited")
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}

	// Cache the verdict (best-effort, never block the response on Redis).
	if err == nil && h.RDB != nil {
		ttl := 15 * time.Second // deny: short, don't block a new domain long
		val := "0"
		if allowed {
			ttl = 120 * time.Second // allow: longer, cuts re-ask DB hits
			val = "1"
		}
		rctx, c := context.WithTimeout(context.Background(), 150*time.Millisecond)
		_ = h.RDB.Set(rctx, decKey, val, ttl).Err()
		c()
	}

	if !allowed {
		h.Metrics.AskDecision("deny")
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	h.Metrics.AskDecision("allow")
	w.WriteHeader(http.StatusOK)
}

// domainAllowed returns true when an issuance-eligible route exists for the
// domain. Subdomains under a route's "*.zone" alias are deliberately NOT
// allowed: the zone's DNS-01 policy is not on-demand, so Caddy serves them from
// the automate cert without asking; allowing them here would mint one HTTP-01
// cert per random SNI whenever that policy is missing. Two-step so the common case stays index-backed:
//  1. exact `domain = ?` uses idx_route_domain (fast, no scan).
//  2. only on miss, fall back to the alias scan (FIND_IN_SET can't use an
//     index). Aliases are rare, so the scan almost never runs.
func (h *AskHandler) domainAllowed(ctx context.Context, db *sql.DB, domain, ip string) (bool, error) {
	if h.PerIPPerMin > 0 && h.RDB != nil {
		rctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		count, err := middleware.IncrWithTTL(rctx, h.RDB, "hpg:ask:rl:"+ip, time.Minute)
		cancel()
		if err == nil && count > int64(h.PerIPPerMin) {
			candidate, err := h.fallbackCandidate(ctx, db, domain)
			if err != nil {
				return false, err
			}
			if !candidate {
				if h.Logger != nil {
					h.Logger.Warn("ask rate limited", "ip", ip, "n", count)
				}
				return false, errAskLimited
			}
		}
	}

	var n int
	// domain_verified = 1 required: an unverified (unproven-ownership) route must
	// never get a cert, else a squatter's pre-claim yields a valid LE cert for the
	// victim host once the real owner points DNS here.
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM routes
		 WHERE domain = ? AND status IN ('dns_ok','active','pending_ssl') AND ssl_enabled = 1 AND domain_verified = 1`,
		domain,
	).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	// WSS transport: the node tunnel hostname needs its own cert (it serves the
	// /wg-tunnel WebSocket route, which is not a routes row). Allow it only when
	// WSS is actually configured for that node (transport<>udp AND a backend port).
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM caddy_nodes
		 WHERE tunnel_transport <> 'udp' AND tunnel_wstunnel_port IS NOT NULL
		   AND LOWER(SUBSTRING_INDEX(tunnel_endpoint, ':', 1)) = ?`,
		domain,
	).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	// Alias fallback, keyed on aliases_verified: an alias inherits nothing from
	// the parent route's proof, or bolting a victim hostname onto an owned route
	// would mint a certificate for it. FIND_IN_SET ignores leading/trailing
	// spaces only inside set entries, so the list is stored space-stripped.
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM routes
		 WHERE aliases_verified IS NOT NULL AND aliases_verified <> ''
		   AND FIND_IN_SET(?, REPLACE(aliases_verified, ' ', '')) > 0
		   AND status IN ('dns_ok','active','pending_ssl') AND ssl_enabled = 1 AND domain_verified = 1`,
		domain,
	).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// A node shares its budget across tenants. Over budget, share one scan for
// unknown names and still check each candidate against the live issuance rules.
func (h *AskHandler) fallbackCandidate(ctx context.Context, db *sql.DB, domain string) (bool, error) {
	h.fallbackMu.Lock()
	if h.fallback == nil || h.fallback.db != db {
		h.fallback = &askSnapshot{db: db}
	}
	s := h.fallback
	if s.loading == nil && !time.Now().Before(s.until) {
		s.loading = make(chan struct{})
		h.fallbackMu.Unlock()
		names, err := loadAskNames(db)
		h.fallbackMu.Lock()
		if err == nil {
			s.names = names
		}
		// Back off even on failure. Never publish a partial snapshot.
		s.err = err
		s.until = time.Now().Add(5 * time.Second)
		close(s.loading)
		s.loading = nil
	} else if s.loading != nil && s.names == nil {
		// Only callers without a previous snapshot need to wait.
		ready := s.loading
		h.fallbackMu.Unlock()
		select {
		case <-ready:
			h.fallbackMu.Lock()
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	defer h.fallbackMu.Unlock()
	if s.names == nil {
		return false, s.err
	}
	return s.names[domain], nil
}

func loadAskNames(db *sql.DB) (map[string]bool, error) {
	// This refresh serves all peers, even if the initiating request goes away.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	rows, err := db.QueryContext(ctx, `
		SELECT domain, REPLACE(COALESCE(aliases_verified, ''), ' ', '') FROM routes
		 WHERE status IN ('dns_ok','active','pending_ssl') AND ssl_enabled = 1 AND domain_verified = 1
		UNION ALL
		SELECT SUBSTRING_INDEX(tunnel_endpoint, ':', 1), '' FROM caddy_nodes
		 WHERE tunnel_transport <> 'udp' AND tunnel_wstunnel_port IS NOT NULL AND tunnel_endpoint IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := make(map[string]bool)
	for rows.Next() {
		var primary, aliases string
		if err := rows.Scan(&primary, &aliases); err != nil {
			return nil, err
		}
		names[strings.ToLower(primary)] = true
		for name := range strings.SplitSeq(aliases, ",") {
			if name != "" {
				names[strings.ToLower(strings.TrimSpace(name))] = true
			}
		}
	}
	return names, rows.Err()
}

// Legacy package-level handler kept so server.go old route registration
// compiles. Real /internal/ask is wired through AskHandler.
func CaddyAsk(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "denied", http.StatusForbidden)
}
