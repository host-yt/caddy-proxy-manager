package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// IdleSettingKey holds the idle timeout in minutes; 0 or missing = off.
	IdleSettingKey = "session.idle_minutes"
	MinIdleMinutes = 5
	MaxIdleMinutes = 1440

	// Not under hpg:sess: - the legacy revoke sweep decodes everything there.
	seenKeyPrefix = "hpg:seen:"
	seenEvery     = time.Minute
	idleCacheTTL  = 30 * time.Second
)

type idleSetting struct {
	limit time.Duration
	at    time.Time
}

// SetIdleSource wires the DB holding the idle timeout. Without one, or before
// the DB is installed, sessions only have their absolute lifetime.
func (m *Manager) SetIdleSource(db func() *sql.DB) { m.idleDB = db }

// ForgetIdleLimit makes this process re-read the setting on the next request.
func (m *Manager) ForgetIdleLimit() {
	if m != nil {
		m.idleCache.Store(nil)
	}
}

func (m *Manager) idleLimit(ctx context.Context) (time.Duration, error) {
	if m.idleDB == nil {
		return 0, nil
	}
	if c := m.idleCache.Load(); c != nil && time.Since(c.at) < idleCacheTTL {
		return c.limit, nil
	}
	db := m.idleDB()
	if db == nil {
		return 0, nil
	}
	var v string
	err := db.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key` = ?", IdleSettingKey).Scan(&v)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("read idle timeout: %w", err)
	}
	limit := parseIdleMinutes(v)
	m.idleCache.Store(&idleSetting{limit: limit, at: time.Now()})
	return limit, nil
}

// parseIdleMinutes tolerates a value written around the settings form: refusing
// it would lock every operator out of the page that fixes it.
func parseIdleMinutes(v string) time.Duration {
	if v = strings.TrimSpace(v); v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		slog.Warn("ignoring invalid session idle timeout", "setting", IdleSettingKey)
		return 0
	}
	if n <= 0 {
		return 0
	}
	return time.Duration(min(max(n, MinIdleMinutes), MaxIdleMinutes)) * time.Minute
}

func seenKey(id string) string { return seenKeyPrefix + sha256Hex(id) }

// checkActivity applies the idle timeout and records activity. false means the
// session idled out; an error means that could not be decided.
func (m *Manager) checkActivity(ctx context.Context, r *http.Request, id string, s *Session) (bool, error) {
	limit, err := m.idleLimit(ctx)
	if err != nil {
		return false, err
	}
	last, err := readSeen(ctx, m.rdb, id)
	if limit > 0 {
		if err != nil {
			return false, fmt.Errorf("read activity: %w", err)
		}
		active := last
		if active.IsZero() {
			active = s.CreatedAt
		}
		if time.Since(active) > limit {
			return false, nil
		}
	}
	if err == nil && !backgroundRequest(r) {
		writeSeen(ctx, m.rdb, id, last, m.ttlOf(s))
	}
	return true, nil
}

// TouchSession records activity of an access portal session.
func TouchSession(ctx context.Context, rdb sessionRedis, id string, ttl time.Duration) {
	if last, err := readSeen(ctx, rdb, id); err == nil {
		writeSeen(ctx, rdb, id, last, ttl)
	}
}

func readSeen(ctx context.Context, rdb sessionRedis, id string) (time.Time, error) {
	v, err := rdb.Get(ctx, seenKey(id)).Result()
	if isRedisMiss(err) {
		return time.Time{}, nil
	}
	return parseSeen(v), err
}

// writeSeen never touches the session record: rewriting it could bring back a
// session that was revoked a moment ago. A lost write only ages the session.
func writeSeen(ctx context.Context, rdb sessionRedis, id string, last time.Time, ttl time.Duration) {
	if now := time.Now(); now.Sub(last) >= seenEvery {
		_ = rdb.Set(ctx, seenKey(id), now.Unix(), ttl).Err()
	}
}

// backgroundRequest spots requests a page makes on its own, so an unattended
// tab cannot keep a session alive. live.js is not listed: it only fetches in
// response to typing.
func backgroundRequest(r *http.Request) bool {
	p := r.URL.Path
	// The cookie also travels with assets and with the bearer-token API that
	// the tunnels page polls.
	for _, prefix := range []string{"/api/", "/static/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	return p == "/healthz" || p == "/readyz" || strings.HasSuffix(p, ".json") ||
		strings.HasSuffix(p, "/logs/stream") || r.URL.Query().Get("auto") == "1"
}
