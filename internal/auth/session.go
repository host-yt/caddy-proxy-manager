package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

// Session is the server-side record keyed by a random session ID.
//
// During admin impersonation, UserID/Email/Role/ClientID reflect the
// impersonated *client* (so middleware role gates and per-client
// queries Just Work), while ImpersonatorUserID/ImpersonatorEmail carry
// the original admin's identity for accountability. Audit writes
// attribute the actor to ImpersonatorUserID when set and stamp the
// impersonated user into meta - see internal/audit.
type Session struct {
	UserID   int64  `json:"user_id"`
	Email    string `json:"email"`
	Role     string `json:"role"`
	ClientID int64  `json:"client_id,omitempty"`
	// ResellerID is set for a reseller-admin (a role=admin user tied to a
	// reseller); 0 = platform admin / non-reseller. Stamped at login so the
	// reseller-admin route boundary needs no per-request DB lookup.
	ResellerID int64 `json:"reseller_id,omitempty"`
	// Restricted mirrors users.is_restricted: a client-scoped admin with no
	// reseller. Same default-deny route boundary as a reseller-admin.
	Restricted bool `json:"restricted,omitempty"`
	// Epoch is users.auth_epoch at mint time; Load rejects the session once
	// the stored epoch moves (role/scope/password/active change or delete).
	Epoch int64 `json:"ep"`
	// ImpersonatorEpoch does the same for the admin behind an impersonation.
	ImpersonatorEpoch   int64  `json:"imp_ep,omitempty"`
	Binding             string `json:"binding,omitempty"`
	ImpersonatorBinding string `json:"imp_binding,omitempty"`
	// Ver is the session schema version. Load rejects anything below
	// sessionSchemaVer so a pre-Restricted session cannot fail open.
	Ver                int       `json:"v,omitempty"`
	CSRFToken          string    `json:"csrf"`
	CreatedAt          time.Time `json:"created_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	ImpersonatorUserID int64     `json:"impersonator_user_id,omitempty"`
	ImpersonatorEmail  string    `json:"impersonator_email,omitempty"`
	// Where the session was created; empty on sessions from older versions.
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"ua,omitempty"` // untrusted
}

// impersonationTTL bounds how long an admin can act as a client before
// signing in again.
const impersonationTTL = time.Hour

// capImpersonation applies the limit to records minted with the full session
// lifetime, by an older version or by an older replica during an upgrade.
func (s *Session) capImpersonation() {
	if end := s.CreatedAt.Add(impersonationTTL); s.IsImpersonating() && s.ExpiresAt.After(end) {
		s.ExpiresAt = end
	}
}

// IsImpersonating reports whether the session is an admin acting as a client.
func (s *Session) IsImpersonating() bool { return s != nil && s.ImpersonatorUserID > 0 }

// sessionRedis is the Redis subset Manager uses, as an interface so tests can
// inject failures without a live server.
type sessionRedis interface {
	Get(ctx context.Context, key string) *redis.StringCmd
	MGet(ctx context.Context, keys ...string) *redis.SliceCmd
	Set(ctx context.Context, key string, value any, expiration time.Duration) *redis.StatusCmd
	Del(ctx context.Context, keys ...string) *redis.IntCmd
	Scan(ctx context.Context, cursor uint64, match string, count int64) *redis.ScanCmd
}

// redisScanCount is keys examined per SCAN round trip, not keys returned. SCAN
// walks the whole keyspace, which rate-limit counters grow by tens of
// thousands during a login flood; small steps then outlast the readiness
// deadline and take a healthy replica out of rotation.
const redisScanCount = 5000

// isRedisMiss reports a "key not found" as opposed to a transport failure.
func isRedisMiss(err error) bool { return errors.Is(err, redis.Nil) }

// Manager creates, reads, and revokes sessions in Redis.
type Manager struct {
	rdb sessionRedis
	// db is the authoritative auth-epoch source; nil disables the DB fallback.
	db         *sql.DB
	cookieName string
	secure     bool
	// strictSecure keeps Secure on even when a request does not look like
	// HTTPS (SESSION_COOKIE_SECURE_STRICT).
	strictSecure bool
	sameSite     http.SameSite
	ttl          time.Duration
	// fleet holds this replica's generation heartbeat state; nil until
	// StartGenerationHeartbeat runs.
	fleet atomic.Pointer[fleetBeacon]
	// idleDB is the source of the idle timeout; nil turns it off.
	idleDB    func() *sql.DB
	idleCache atomic.Pointer[idleSetting]
}

// ttlOf is the absolute lifetime of s.
func (m *Manager) ttlOf(s *Session) time.Duration {
	if s.IsImpersonating() {
		return min(m.ttl, impersonationTTL)
	}
	return m.ttl
}

func NewSessionManager(rdb *redis.Client, cookieName string, secure bool, sameSite string, ttl time.Duration) *Manager {
	ss := http.SameSiteLaxMode
	switch sameSite {
	case "strict":
		ss = http.SameSiteStrictMode
	case "none":
		ss = http.SameSiteNoneMode
	}
	m := &Manager{cookieName: cookieName, secure: secure, sameSite: ss, ttl: ttl}
	// Keep the interface nil for a nil client so the m.rdb == nil guards hold.
	if rdb != nil {
		m.rdb = rdb
	}
	return m
}

// SetEpochSource wires the DB used to verify auth epochs on a cache miss.
func (m *Manager) SetEpochSource(db *sql.DB) { m.db = db }

// The namespace carries the schema version. A rolling upgrade runs old and new
// replicas side by side, and an old replica silently ignores Restricted/Epoch -
// reading a confined session as a full platform admin. Separate namespaces mean
// it simply cannot see them.
const sessionKeyPrefix = "hpg:sess2:"

// legacySessionKeyPrefix is the pre-versioning namespace. Nothing is minted
// there any more, but a revoke must still clear it: during a rolling upgrade an
// old replica is happily serving those keys and never sees the epoch bump.
const legacySessionKeyPrefix = "hpg:sess:"

// PortalSessionKeyPrefix is the forward-auth portal's namespace. Revocation
// must reach every session KIND, not just the panel's: a portal session lives
// up to 30 days and used to survive a disabled account entirely.
const PortalSessionKeyPrefix = "hpg:portal:sess:"

// revokablePrefixes is the full set a user revoke sweeps. Add a namespace here
// the moment one is minted, or the sweep silently skips it.
var revokablePrefixes = []string{sessionKeyPrefix, legacySessionKeyPrefix, PortalSessionKeyPrefix}

// sessionSchemaVer invalidates sessions minted before a security-relevant
// field was added. Bump it whenever a missing field would fail open.
// Ver 2 adds Epoch: a pre-epoch session was minted from claims that were
// never re-verified, so drop them all rather than trust a zero epoch.
const sessionSchemaVer = 2

// CookieSecure exposes the configured Secure flag for callers that issue
// companion short-lived cookies (e.g. pending-2fa).
func (m *Manager) CookieSecure() bool { return m.secure }

// SetStrictSecure makes Secure unconditional (when configured on), instead of
// dropping it for requests that do not look like HTTPS. Set it once the panel
// is only ever reached over TLS: without it, a TLS-terminating proxy that
// forgets X-Forwarded-Proto makes every session cookie non-Secure, and that
// cookie will then also travel over plain HTTP.
func (m *Manager) SetStrictSecure(v bool) { m.strictSecure = v }

// SecureForRequest returns the effective Secure value for a cookie written in
// response to r. Secure is kept only when the request actually arrived over a
// secure context; otherwise we must not set it. Browsers silently drop a
// Secure cookie sent over plain HTTP (e.g. first-run access via http://<IP>),
// which otherwise causes an infinite login loop. Never upgrades: if the config
// disables Secure it stays off. SetStrictSecure removes the downgrade.
func (m *Manager) SecureForRequest(r *http.Request) bool {
	if !m.secure {
		return false
	}
	if m.strictSecure || requestIsHTTPS(r) {
		return true
	}
	// Loud once per process: on a TLS deployment this means the fronting proxy
	// is not passing X-Forwarded-Proto, and every cookie is being issued
	// without Secure.
	insecureCookieWarn.Do(func() {
		slog.Warn("issuing session cookies without Secure: request did not look like HTTPS " +
			"(no TLS, no X-Forwarded-Proto: https). If the panel is behind a TLS proxy, fix the header " +
			"or set SESSION_COOKIE_SECURE_STRICT=1")
	})
	return false
}

// ClearCookie expires a companion cookie with the same attributes it was
// issued with, so the deletion is not itself a weaker cookie.
func (m *Manager) ClearCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", HttpOnly: true,
		Secure: m.SecureForRequest(r), SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
}

// insecureCookieWarn keeps the downgrade warning to one line per process.
var insecureCookieWarn sync.Once

// requestIsHTTPS reports whether r reached us over TLS, either directly or via
// a fronting proxy (Caddy) that set X-Forwarded-Proto. A spoofed header on a
// plain-HTTP request only makes that same request's cookie fail to set, so
// this is not a trust boundary for us.
func requestIsHTTPS(r *http.Request) bool {
	if r == nil {
		return true // no request context: fall back to configured default
	}
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// NewSession describes the identity a session is minted for. Every field must
// come from a fresh users-row read, never from a cached ticket or claim.
// ResellerID is non-zero only for a reseller-admin; during impersonation the
// non-Impersonator fields describe the *target* (never the acting admin).
type NewSession struct {
	UserID     int64
	Email      string
	Role       string
	ClientID   int64
	ResellerID int64
	Restricted bool
	Epoch      int64

	ImpersonatorUserID int64
	ImpersonatorEmail  string
	ImpersonatorEpoch  int64
}

// Create stores a new session in Redis and writes the cookie.
func (m *Manager) Create(ctx context.Context, w http.ResponseWriter, r *http.Request, ns NewSession) (*Session, error) {
	if m == nil || m.rdb == nil {
		return nil, errors.New("session store unavailable")
	}
	id, err := randomID(32)
	if err != nil {
		return nil, err
	}
	csrf, err := randomID(16)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	s := &Session{
		UserID:             ns.UserID,
		Email:              ns.Email,
		Role:               ns.Role,
		ClientID:           ns.ClientID,
		ResellerID:         ns.ResellerID,
		Restricted:         ns.Restricted,
		Epoch:              ns.Epoch,
		ImpersonatorEpoch:  ns.ImpersonatorEpoch,
		Ver:                sessionSchemaVer,
		CSRFToken:          csrf,
		CreatedAt:          now,
		ImpersonatorUserID: ns.ImpersonatorUserID,
		ImpersonatorEmail:  ns.ImpersonatorEmail,
		IP:                 security.ClientIP(r),
	}
	if r != nil {
		s.UserAgent = ClipUserAgent(r.UserAgent())
	}
	ttl := m.ttlOf(s)
	s.ExpiresAt = now.Add(ttl)
	s.Binding, err = SessionBinding(ctx, m.db, ns.UserID, ns.Epoch, ns.Email)
	if err != nil {
		return nil, err
	}
	if ns.ImpersonatorUserID > 0 {
		s.ImpersonatorBinding, err = SessionBinding(ctx, m.db, ns.ImpersonatorUserID, ns.ImpersonatorEpoch, ns.ImpersonatorEmail)
		if err != nil {
			return nil, err
		}
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	if err := m.rdb.Set(ctx, sessionKeyPrefix+id, b, ttl).Err(); err != nil {
		return nil, fmt.Errorf("redis set: %w", err)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     m.cookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.SecureForRequest(r),
		SameSite: m.sameSite,
		Expires:  s.ExpiresAt,
	})
	return s, nil
}

// Load reads a session by request cookie. Returns (nil, nil) when missing.
func (m *Manager) Load(ctx context.Context, r *http.Request) (*Session, error) {
	c, err := r.Cookie(m.cookieName)
	if errors.Is(err, http.ErrNoCookie) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if m.rdb == nil {
		return nil, errors.New("session store unavailable")
	}
	// Bound the Redis read: a slow/blippy Redis must not pin every
	// authenticated request for the full HTTP request timeout. On timeout
	// we treat it as no session (graceful redirect to login) rather than
	// hanging the whole page.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	b, err := m.rdb.Get(ctx, sessionKeyPrefix+c.Value).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("redis get: %w", err)
	}
	var s Session
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	// Stale schema: drop it and force a fresh login rather than trust
	// zero-valued security fields.
	if s.Ver < sessionSchemaVer {
		m.rdb.Del(ctx, sessionKeyPrefix+c.Value)
		return nil, nil
	}
	if s.capImpersonation(); s.IsImpersonating() && time.Now().After(s.ExpiresAt) {
		m.rdb.Del(ctx, sessionKeyPrefix+c.Value)
		return nil, nil
	}
	// Durable revocation: a stale session dies here even when the Redis purge
	// that should have deleted it failed. An indeterminate read (DB blip) denies
	// the request but keeps the session, so an outage cannot log everyone out.
	ok, eerr := m.epochValid(ctx, &s)
	if eerr != nil {
		return nil, fmt.Errorf("epoch check: %w", eerr)
	}
	if !ok {
		m.rdb.Del(ctx, sessionKeyPrefix+c.Value)
		return nil, nil
	}
	ok, err = m.checkActivity(ctx, r, c.Value, &s)
	if err != nil {
		return nil, fmt.Errorf("idle check: %w", err)
	}
	if !ok {
		m.rdb.Del(ctx, sessionKeyPrefix+c.Value)
		return nil, nil
	}
	return &s, nil
}

// DestroyAllForUser scans every active session in Redis and deletes the ones
// belonging to `userID`, either as the effective identity or as the admin
// behind an impersonation. Returns the count of *confirmed* deletions and a
// non-nil error when any scan/read/delete failed, so callers never report a
// revocation that may not have happened. The durable guarantee is the auth
// epoch (see RevokeUser); this purge is the fast path.
//
// No cookie is cleared because the caller is not necessarily the same browser
// that owns the session being killed.
func (m *Manager) DestroyAllForUser(ctx context.Context, userID int64) (int, error) {
	if m == nil || m.rdb == nil {
		return 0, nil
	}
	var (
		killed int
		errs   []error
	)
	for _, prefix := range revokablePrefixes {
		n, perr := m.destroyForUserIn(ctx, prefix, userID)
		killed += n
		if perr != nil {
			errs = append(errs, perr)
		}
	}
	return killed, errors.Join(errs...)
}

// sessionOwner decodes the identity of ANY session kind: the panel and the
// portal serialise the user id under different keys, and a revoke that only
// understands one shape silently leaves the other kind alive.
type sessionOwner struct {
	UserID             int64 `json:"user_id"`
	PortalUserID       int64 `json:"u"`
	ImpersonatorUserID int64 `json:"impersonator_user_id"`
}

func (o sessionOwner) owns(userID int64) bool {
	return userID != 0 &&
		(o.UserID == userID || o.PortalUserID == userID || o.ImpersonatorUserID == userID)
}

// destroyForUserIn purges one namespace. Legacy keys carry no Ver/Epoch, so a
// decode yielding UserID 0 simply never matches and is left alone.
func (m *Manager) destroyForUserIn(ctx context.Context, prefix string, userID int64) (int, error) {
	var (
		cursor uint64
		killed int
		errs   []error
	)
	for {
		keys, next, err := m.rdb.Scan(ctx, cursor, prefix+"*", redisScanCount).Result()
		if err != nil {
			errs = append(errs, fmt.Errorf("scan: %w", err))
			return killed, errors.Join(errs...)
		}
		for _, k := range keys {
			b, err := m.rdb.Get(ctx, k).Bytes()
			if isRedisMiss(err) {
				continue // expired between SCAN and GET: already gone
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("read session: %w", err))
				continue
			}
			var owner sessionOwner
			if uerr := json.Unmarshal(b, &owner); uerr != nil {
				errs = append(errs, fmt.Errorf("decode session: %w", uerr))
				continue
			}
			if !owner.owns(userID) {
				continue
			}
			n, derr := m.rdb.Del(ctx, k).Result()
			if derr != nil {
				errs = append(errs, fmt.Errorf("delete session: %w", derr))
				continue
			}
			killed += int(n)
		}
		cursor = next
		if cursor == 0 {
			break
		}
	}
	return killed, errors.Join(errs...)
}

// Logout falls back to invalidating the user's sessions without retiring API keys.
func (m *Manager) Logout(ctx context.Context, w http.ResponseWriter, r *http.Request, s *Session) error {
	if err := m.Destroy(ctx, w, r); err == nil || s == nil || m.db == nil {
		return err
	}
	binding, err := randomID(24)
	if err != nil {
		return err
	}
	where, args := sessionCondition(s.UserID, s.Epoch, s.Binding)
	//nolint:gosec // sessionCondition supplies only fixed SQL and bound arguments.
	_, err = m.db.ExecContext(ctx, "UPDATE users SET session_binding = ? WHERE "+where, append([]any{binding}, args...)...)
	return err
}

// Destroy removes the session and clears the cookie. The cookie is cleared
// even when the Redis delete fails; that error is logged and returned so the
// caller can revoke the session another way (see RevokeUser).
func (m *Manager) Destroy(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	var delErr error
	if c, err := r.Cookie(m.cookieName); err == nil {
		if delErr = m.rdb.Del(ctx, sessionKeyPrefix+c.Value).Err(); delErr != nil {
			slog.Error("session destroy: redis delete failed", "err", delErr)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     m.cookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   m.SecureForRequest(r),
		SameSite: m.sameSite,
		MaxAge:   -1,
	})
	return delErr
}

func randomID(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
