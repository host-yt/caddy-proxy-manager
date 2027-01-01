package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxListedSessions caps the rows on a sessions page.
	MaxListedSessions  = 200
	sessionScanTimeout = 5 * time.Second
	maxUserAgentBytes  = 255
)

var (
	// ErrSessionStore means Redis could not be read, so the list is unknown.
	ErrSessionStore = errors.New("auth: session store unavailable")
	// ErrSessionNotFound covers unknown, expired and foreign sessions alike.
	ErrSessionNotFound = errors.New("auth: session not found")
	// ErrCurrentSession means the caller tried to end the session in use.
	ErrCurrentSession = errors.New("auth: current session")
)

// SessionInfo is one row of a user's session list. It never carries the Redis
// key: that is the cookie value, so knowing it means owning the session.
type SessionInfo struct {
	Hash      string // hex SHA-256 of the Redis key
	Portal    bool
	Host      string // access portal only
	CreatedAt time.Time
	LastSeen  time.Time // zero when never recorded
	ExpiresAt time.Time
	IP        string
	UserAgent string
	Current   bool
	// SupportAccess marks an admin acting as the viewer; IP and UserAgent are
	// blank because they belong to the admin.
	SupportAccess bool
	// ImpersonatedEmail is set when the viewer is the admin of the session.
	ImpersonatedEmail string
}

// storedSession decodes panel and access portal records.
type storedSession struct {
	Session
	PortalUserID    int64     `json:"u"`
	PortalHost      string    `json:"h"`
	PortalCreatedAt time.Time `json:"c"`
	PortalExpiresAt time.Time `json:"x"`
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ClipUserAgent bounds an untrusted User-Agent header before it is stored.
func ClipUserAgent(ua string) string {
	return strings.ToValidUTF8(ua[:min(len(ua), maxUserAgentBytes)], "")
}

// currentKey is the Redis key of the session that sent r.
func (m *Manager) currentKey(r *http.Request) string {
	if c, err := r.Cookie(m.cookieName); err == nil && c.Value != "" {
		return sessionKeyPrefix + c.Value
	}
	return ""
}

// eachStored calls fn for every readable value under prefix. SCAN may repeat a
// key, and values of other types are skipped.
func (m *Manager) eachStored(ctx context.Context, prefix string, fn func(key, value string)) error {
	var (
		cursor uint64
		errs   []error
	)
	for {
		keys, next, err := m.rdb.Scan(ctx, cursor, prefix+"*", redisScanCount).Result()
		if err != nil {
			return errors.Join(append(errs, fmt.Errorf("scan: %w", err))...)
		}
		if len(keys) > 0 {
			vals, err := m.rdb.MGet(ctx, keys...).Result()
			if err != nil {
				errs = append(errs, fmt.Errorf("read: %w", err))
			}
			for i, v := range vals {
				if s, ok := v.(string); ok {
					fn(keys[i], s)
				}
			}
		}
		if cursor = next; cursor == 0 {
			return errors.Join(errs...)
		}
	}
}

// ListSessions returns the live sessions of cur's user, the current one first,
// and whether more than MaxListedSessions exist.
func (m *Manager) ListSessions(ctx context.Context, r *http.Request, cur *Session) ([]SessionInfo, bool, error) {
	if m == nil || m.rdb == nil || cur == nil {
		return nil, false, ErrSessionStore
	}
	ctx, cancel := context.WithTimeout(ctx, sessionScanTimeout)
	defer cancel()

	current, now := m.currentKey(r), time.Now()
	found := map[string]SessionInfo{}
	for _, prefix := range []string{sessionKeyPrefix, PortalSessionKeyPrefix} {
		err := m.eachStored(ctx, prefix, func(key, value string) {
			var rec storedSession
			if json.Unmarshal([]byte(value), &rec) != nil {
				return
			}
			info, ok := rec.describe(prefix, cur)
			if !ok || now.After(info.ExpiresAt) {
				return
			}
			info.Hash, info.Current = sha256Hex(key), key == current
			found[key] = info
		})
		if err != nil {
			return nil, false, fmt.Errorf("%w: %w", ErrSessionStore, err)
		}
	}

	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	newest := func(a, b SessionInfo, at, bt time.Time) int {
		if a.Current != b.Current {
			if a.Current {
				return -1
			}
			return 1
		}
		if c := bt.Compare(at); c != 0 {
			return c
		}
		return strings.Compare(a.Hash, b.Hash)
	}
	slices.SortFunc(keys, func(a, b string) int {
		return newest(found[a], found[b], found[a].CreatedAt, found[b].CreatedAt)
	})
	truncated := len(keys) > MaxListedSessions
	keys = keys[:min(len(keys), MaxListedSessions)]
	if len(keys) == 0 {
		return nil, false, nil
	}

	seenKeys := make([]string, len(keys))
	for i, k := range keys {
		seenKeys[i] = seenKey(sessionID(k))
	}
	seen, err := m.rdb.MGet(ctx, seenKeys...).Result()
	if err != nil {
		return nil, false, fmt.Errorf("%w: read activity: %w", ErrSessionStore, err)
	}
	// An unreadable limit only means that idle rows stay visible.
	limit, _ := m.idleLimit(ctx)
	out := make([]SessionInfo, 0, len(keys))
	for i, k := range keys {
		info := found[k]
		if s, ok := seen[i].(string); ok {
			info.LastSeen = parseSeen(s)
		}
		// Load would refuse this one, so it is not a live session any more.
		if limit > 0 && !info.Portal && !info.Current && now.Sub(info.active()) > limit {
			continue
		}
		out = append(out, info)
	}
	slices.SortFunc(out, func(a, b SessionInfo) int { return newest(a, b, a.active(), b.active()) })
	return out, truncated, nil
}

func (i SessionInfo) active() time.Time {
	if i.LastSeen.IsZero() {
		return i.CreatedAt
	}
	return i.LastSeen
}

// describe builds the row cur may see, or false when the record is not a
// usable session of that user. Comparing epoch and binding with the caller's
// verified session also hides leftovers of a deleted account whose numeric id
// was reused.
func (rec *storedSession) describe(prefix string, cur *Session) (SessionInfo, bool) {
	same := func(uid, epoch int64, binding string) bool {
		return uid != 0 && uid == cur.UserID && epoch == cur.Epoch && binding == cur.Binding
	}
	if prefix == PortalSessionKeyPrefix {
		return SessionInfo{
			Portal: true, Host: rec.PortalHost, IP: rec.IP, UserAgent: rec.UserAgent,
			CreatedAt: rec.PortalCreatedAt, ExpiresAt: rec.PortalExpiresAt,
		}, same(rec.PortalUserID, rec.Epoch, rec.Binding)
	}
	if rec.Ver < sessionSchemaVer {
		return SessionInfo{}, false
	}
	rec.capImpersonation()
	info := SessionInfo{CreatedAt: rec.CreatedAt, ExpiresAt: rec.ExpiresAt}
	if same(rec.UserID, rec.Epoch, rec.Binding) {
		if rec.IsImpersonating() {
			info.SupportAccess = true
			return info, true
		}
		info.IP, info.UserAgent = rec.IP, rec.UserAgent
		return info, true
	}
	// While impersonating, cur is the client and must not match here.
	if !cur.IsImpersonating() && same(rec.ImpersonatorUserID, rec.ImpersonatorEpoch, rec.ImpersonatorBinding) {
		info.IP, info.UserAgent, info.ImpersonatedEmail = rec.IP, rec.UserAgent, rec.Email
		return info, true
	}
	return SessionInfo{}, false
}

// RevokedSession tells the audit log what was ended.
type RevokedSession struct {
	Portal bool
	UserID int64 // whose panel it showed: the client during impersonation
	// ImpersonatorUserID is the admin who was acting as UserID, or 0.
	ImpersonatorUserID int64
}

func (o sessionOwner) revoked() RevokedSession {
	if o.PortalUserID != 0 {
		return RevokedSession{Portal: true, UserID: o.PortalUserID}
	}
	return RevokedSession{UserID: o.UserID, ImpersonatorUserID: o.ImpersonatorUserID}
}

// RevokeSession ends one session of userID, named by SessionInfo.Hash.
func (m *Manager) RevokeSession(ctx context.Context, r *http.Request, userID int64, hash string) (RevokedSession, error) {
	var none RevokedSession
	if m == nil || m.rdb == nil {
		return none, ErrSessionStore
	}
	if len(hash) != sha256.Size*2 {
		return none, ErrSessionNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, sessionScanTimeout)
	defer cancel()
	for _, prefix := range []string{sessionKeyPrefix, PortalSessionKeyPrefix} {
		key, err := m.findByHash(ctx, prefix, hash)
		if err != nil {
			return none, fmt.Errorf("%w: %w", ErrSessionStore, err)
		}
		if key == "" {
			continue
		}
		b, err := m.rdb.Get(ctx, key).Bytes()
		if isRedisMiss(err) {
			return none, ErrSessionNotFound
		}
		if err != nil {
			return none, fmt.Errorf("%w: read: %w", ErrSessionStore, err)
		}
		var owner sessionOwner
		if json.Unmarshal(b, &owner) != nil || !owner.owns(userID) {
			return none, ErrSessionNotFound
		}
		if key == m.currentKey(r) {
			return none, ErrCurrentSession
		}
		// Zero deleted keys means someone else ended it first: same outcome.
		if err := m.rdb.Del(ctx, key).Err(); err != nil {
			return none, fmt.Errorf("%w: delete: %w", ErrSessionStore, err)
		}
		return owner.revoked(), nil
	}
	return none, ErrSessionNotFound
}

func (m *Manager) findByHash(ctx context.Context, prefix, hash string) (string, error) {
	var cursor uint64
	for {
		keys, next, err := m.rdb.Scan(ctx, cursor, prefix+"*", redisScanCount).Result()
		if err != nil {
			return "", fmt.Errorf("scan: %w", err)
		}
		for _, k := range keys {
			if sha256Hex(k) == hash {
				return k, nil
			}
		}
		if cursor = next; cursor == 0 {
			return "", nil
		}
	}
}

// RevokeOtherSessions ends every session of userID except the one that sent r.
// The epoch stays: bumping it would end the current session and retire the
// user's API keys. The list holds confirmed deletions even with an error.
func (m *Manager) RevokeOtherSessions(ctx context.Context, r *http.Request, userID int64) ([]RevokedSession, error) {
	if m == nil || m.rdb == nil {
		return nil, ErrSessionStore
	}
	current := m.currentKey(r)
	if current == "" {
		return nil, ErrSessionNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, sessionScanTimeout)
	defer cancel()
	var (
		killed []RevokedSession
		errs   []error
	)
	for _, prefix := range revokablePrefixes {
		err := m.eachStored(ctx, prefix, func(key, value string) {
			var owner sessionOwner
			if key == current || json.Unmarshal([]byte(value), &owner) != nil || !owner.owns(userID) {
				return
			}
			n, err := m.rdb.Del(ctx, key).Result()
			if err != nil {
				errs = append(errs, fmt.Errorf("delete: %w", err))
				return
			}
			if n > 0 {
				killed = append(killed, owner.revoked())
			}
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return killed, fmt.Errorf("%w: %w", ErrSessionStore, err)
	}
	return killed, nil
}

func sessionID(key string) string {
	for _, p := range []string{sessionKeyPrefix, PortalSessionKeyPrefix} {
		if id, ok := strings.CutPrefix(key, p); ok {
			return id
		}
	}
	return key
}

func parseSeen(s string) time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}
	}
	return time.Unix(n, 0).UTC()
}
