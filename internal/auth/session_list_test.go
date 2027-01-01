package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

var errRedisDown = errors.New("redis down")

func liveSession(uid int64) Session {
	now := time.Now().UTC()
	return Session{
		UserID: uid, Role: "client", Ver: sessionSchemaVer, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		IP: "192.0.2.1", UserAgent: "Browser",
	}
}

func supportSession(client, admin int64) Session {
	s := liveSession(client)
	s.Email, s.ImpersonatorUserID, s.ImpersonatorEmail = "client@example.test", admin, "boss@example.test"
	s.IP, s.UserAgent = "198.51.100.9", "AdminBrowser"
	return s
}

func storePortal(f *fakeRedis, id string, uid int64) {
	now := time.Now().UTC()
	f.vals[PortalSessionKeyPrefix+id] = fmt.Sprintf(`{"h":"app.example","u":%d,"v":2,"c":%q,"x":%q}`,
		uid, now.Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
}

func panelHash(id string) string { return sha256Hex(sessionKeyPrefix + id) }

func listOf(t *testing.T, m *Manager, id string, cur Session) []SessionInfo {
	t.Helper()
	list, _, err := m.ListSessions(t.Context(), reqWithSession(id), &cur)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestListSessionsOwnOnly(t *testing.T) {
	f := newFakeRedis()
	m := testManager(f)
	storeSession(t, f, "mine", liveSession(7))
	storeSession(t, f, "phone", liveSession(7))
	storeSession(t, f, "other", liveSession(8))
	storeSession(t, f, "support", supportSession(7, 2))
	storePortal(f, "portal", 7)
	storePortal(f, "portal-other", 8)
	f.vals[sessionKeyPrefix+"junk"] = "not json"
	f.vals[seenKey("phone")] = "1700000000"
	expired := liveSession(7)
	expired.ExpiresAt = time.Now().Add(-time.Second)
	storeSession(t, f, "expired", expired)
	// A deleted account whose numeric id was reused.
	reused := liveSession(7)
	reused.Binding = "previous owner"
	storeSession(t, f, "reused", reused)

	list := listOf(t, m, "mine", liveSession(7))
	if len(list) != 4 {
		t.Fatalf("got %d rows, want own panel x2, support, portal: %+v", len(list), list)
	}
	if !list[0].Current || list[0].Hash != panelHash("mine") {
		t.Errorf("current session is not first: %+v", list[0])
	}
	var portals, supports int
	for _, s := range list {
		if s.Portal {
			portals++
			if s.Host != "app.example" || s.IP != "" {
				t.Errorf("portal row: %+v", s)
			}
		}
		if s.SupportAccess {
			supports++
			if s.IP != "" || s.UserAgent != "" || s.ImpersonatedEmail != "" {
				t.Errorf("support row reveals the admin: %+v", s)
			}
		}
		if s.Hash == panelHash("phone") && s.LastSeen.Unix() != 1700000000 {
			t.Errorf("last activity = %v", s.LastSeen)
		}
	}
	if portals != 1 || supports != 1 {
		t.Errorf("portals = %d, support = %d", portals, supports)
	}

	admin := listOf(t, m, "admin", Session{UserID: 2, Role: "super_admin"})
	if len(admin) != 1 || admin[0].ImpersonatedEmail != "client@example.test" || admin[0].SupportAccess {
		t.Errorf("admin view of the impersonation: %+v", admin)
	}
	// Viewed through the impersonation itself, the admin's own rows stay out.
	storeSession(t, f, "admin-own", liveSession(2))
	for _, s := range listOf(t, m, "support", supportSession(7, 2)) {
		if s.Hash == panelHash("admin-own") {
			t.Error("client view lists an admin session")
		}
	}
}

func TestListSessionsLimitsAndErrors(t *testing.T) {
	f := newFakeRedis()
	m := testManager(f)
	for i := range MaxListedSessions + 5 {
		s := liveSession(7)
		s.CreatedAt = s.CreatedAt.Add(time.Duration(i) * time.Second)
		storeSession(t, f, fmt.Sprintf("s%d", i), s)
	}
	cur := liveSession(7)
	list, truncated, err := m.ListSessions(t.Context(), reqWithSession("s0"), &cur)
	if err != nil || !truncated || len(list) != MaxListedSessions || !list[0].Current {
		t.Fatalf("rows = %d, truncated = %v, err = %v", len(list), truncated, err)
	}
	f.getErr = errRedisDown
	if _, _, err := m.ListSessions(t.Context(), reqWithSession("s0"), &cur); !errors.Is(err, ErrSessionStore) {
		t.Errorf("read failure: %v", err)
	}
	none := NewSessionManager(nil, "hpg_session", false, "lax", time.Hour)
	if _, _, err := none.ListSessions(t.Context(), reqWithSession("s0"), &cur); !errors.Is(err, ErrSessionStore) {
		t.Errorf("no redis: %v", err)
	}
}

func TestListSessionsHidesSecret(t *testing.T) {
	f := newFakeRedis()
	m := testManager(f)
	storeSession(t, f, "secret-panel-id", liveSession(7))
	storePortal(f, "secret-portal-id", 7)
	b, err := json.Marshal(listOf(t, m, "secret-panel-id", liveSession(7)))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "secret") {
		t.Errorf("list carries a session id: %s", b)
	}
	// Callers log these errors.
	f.delErr = errRedisDown
	_, err = m.DestroyAllForUser(t.Context(), 7)
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("revoke error: %v", err)
	}
	f.delErr = nil
	f.vals[sessionKeyPrefix+"secret-junk"] = "not json"
	if _, err = m.DestroyAllForUser(t.Context(), 7); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("decode error: %v", err)
	}
}

func TestClipUserAgent(t *testing.T) {
	if got := ClipUserAgent(strings.Repeat("a", 254) + "\u0142"); got != strings.Repeat("a", 254) {
		t.Errorf("cut inside a rune: %q", got[250:])
	}
	if got := ClipUserAgent("ok\xff"); got != "ok" {
		t.Errorf("invalid bytes kept: %q", got)
	}
}

func TestRevokeSessionForeignHash(t *testing.T) {
	f := newFakeRedis()
	m := testManager(f)
	storeSession(t, f, "mine", liveSession(7))
	storeSession(t, f, "phone", liveSession(7))
	storeSession(t, f, "other", liveSession(8))
	storeSession(t, f, "support", supportSession(7, 2))
	storePortal(f, "portal", 7)
	storePortal(f, "portal-other", 8)
	r := reqWithSession("mine")
	for _, hash := range []string{
		"", "x", strings.Repeat("0", 64), panelHash("other"), sha256Hex(PortalSessionKeyPrefix + "portal-other"),
		sha256Hex("phone"),
	} {
		if _, err := m.RevokeSession(t.Context(), r, 7, hash); !errors.Is(err, ErrSessionNotFound) {
			t.Errorf("hash %q: %v", hash, err)
		}
	}
	if _, err := m.RevokeSession(t.Context(), r, 7, panelHash("mine")); !errors.Is(err, ErrCurrentSession) {
		t.Errorf("current session: %v", err)
	}
	if len(f.vals) != 6 {
		t.Fatalf("a refused revoke deleted something: %d keys left", len(f.vals))
	}
	for _, key := range []string{sessionKeyPrefix + "phone", sessionKeyPrefix + "support", PortalSessionKeyPrefix + "portal"} {
		if _, err := m.RevokeSession(t.Context(), r, 7, sha256Hex(key)); err != nil {
			t.Errorf("own session: %v", err)
		}
		if _, ok := f.vals[key]; ok {
			t.Errorf("%s survived", key)
		}
	}
	if len(f.vals) != 3 {
		t.Errorf("%d keys left, want the current and two foreign ones", len(f.vals))
	}
}

func TestRevokeOthersKeepsCurrent(t *testing.T) {
	f := newFakeRedis()
	m := testManager(f)
	storeSession(t, f, "mine", liveSession(7))
	storeSession(t, f, "phone", liveSession(7))
	storeSession(t, f, "support", supportSession(7, 2))
	storeSession(t, f, "other", liveSession(8))
	storePortal(f, "portal", 7)
	f.vals[legacySessionKeyPrefix+"old"] = `{"user_id":7}`
	f.vals[sessionKeyPrefix+"junk"] = "not json"

	if _, err := m.RevokeOtherSessions(t.Context(), httptest.NewRequest(http.MethodPost, "/", nil), 7); err == nil {
		t.Error("must refuse without a current session")
	}
	n, err := m.RevokeOtherSessions(t.Context(), reqWithSession("mine"), 7)
	if err != nil || len(n) != 4 {
		t.Fatalf("revoked = %+v, err = %v", n, err)
	}
	if !slices.Contains(n, RevokedSession{UserID: 7, ImpersonatorUserID: 2}) || !slices.Contains(n, RevokedSession{Portal: true, UserID: 7}) {
		t.Errorf("kinds: %+v", n)
	}
	for _, id := range []string{"mine", "other", "junk"} {
		if _, ok := f.vals[sessionKeyPrefix+id]; !ok {
			t.Errorf("%s was deleted", id)
		}
	}
}

func TestRevokeReportsRedisFailure(t *testing.T) {
	for name, fail := range map[string]func(*fakeRedis){
		"scan":   func(f *fakeRedis) { f.scanErr = errRedisDown },
		"read":   func(f *fakeRedis) { f.getErr = errRedisDown },
		"delete": func(f *fakeRedis) { f.delErr = errRedisDown },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeRedis()
			m := testManager(f)
			storeSession(t, f, "mine", liveSession(7))
			storeSession(t, f, "phone", liveSession(7))
			fail(f)
			_, err := m.RevokeSession(t.Context(), reqWithSession("mine"), 7, panelHash("phone"))
			if !errors.Is(err, ErrSessionStore) || strings.Contains(err.Error(), "phone") {
				t.Errorf("revoke: %v", err)
			}
			n, err := m.RevokeOtherSessions(t.Context(), reqWithSession("mine"), 7)
			if len(n) != 0 || !errors.Is(err, ErrSessionStore) || strings.Contains(err.Error(), "phone") {
				t.Errorf("revoke others: n = %v, err = %v", n, err)
			}
		})
	}
}

// idleManager has one live user in SQLite and returns a session record for it.
func idleManager(t *testing.T, f *fakeRedis, minutes string) (*Manager, *sql.DB, Session) {
	t.Helper()
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "idle.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err = db.Exec(`INSERT INTO users (id, email, password_hash, role) VALUES (7, ?, 'x', 'super_admin')`, idleEmail); err != nil {
		t.Fatal(err)
	}
	m := testManager(f)
	m.SetEpochSource(db)
	m.SetIdleSource(func() *sql.DB { return db })
	setIdle(t, db, minutes)
	s := liveSession(7)
	if s.Epoch, err = UserEpoch(t.Context(), db, 7); err != nil {
		t.Fatal(err)
	}
	if s.Binding, err = SessionBinding(t.Context(), db, 7, s.Epoch, idleEmail); err != nil {
		t.Fatal(err)
	}
	return m, db, s
}

const idleEmail = "idle@example.test"

func setIdle(t *testing.T, db *sql.DB, minutes string) {
	t.Helper()
	if _, err := db.Exec(store.UpsertSettingSQL(), IdleSettingKey, minutes, 0); err != nil {
		t.Fatal(err)
	}
}

func ago(d time.Duration) string { return fmt.Sprint(time.Now().Add(-d).Unix()) }

// seenDown fails activity reads and nothing else.
type seenDown struct{ *fakeRedis }

func (s seenDown) Get(ctx context.Context, key string) *redis.StringCmd {
	if strings.HasPrefix(key, seenKeyPrefix) {
		return redis.NewStringResult("", errRedisDown)
	}
	return s.fakeRedis.Get(ctx, key)
}

func TestIdleTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, minutes, seen string
		created             time.Duration
		seenDown            bool
		alive, wantErr      bool
	}{
		{name: "off", minutes: "0", seen: ago(3 * time.Hour), created: 4 * time.Hour, alive: true},
		{name: "off, activity unreadable", minutes: "0", seenDown: true, alive: true},
		{name: "invalid value is off", minutes: "soon", seen: ago(3 * time.Hour), alive: true},
		{name: "on, active", minutes: "30", seen: ago(29 * time.Minute), created: 4 * time.Hour, alive: true},
		{name: "on, idle", minutes: "30", seen: ago(31 * time.Minute), created: 4 * time.Hour},
		{name: "on, missing key, new session", minutes: "30", created: time.Minute, alive: true},
		{name: "on, missing key, old session", minutes: "30", created: time.Hour},
		{name: "on, activity unreadable", minutes: "30", seenDown: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeRedis()
			m, _, s := idleManager(t, f, tc.minutes)
			s.CreatedAt = time.Now().Add(-tc.created)
			storeSession(t, f, "sid", s)
			if tc.seen != "" {
				f.vals[seenKey("sid")] = tc.seen
			}
			if tc.seenDown {
				m.rdb = seenDown{f}
			}
			got, err := m.Load(t.Context(), reqWithSession("sid"))
			if (got != nil) != tc.alive || (err != nil) != tc.wantErr {
				t.Fatalf("session = %v, err = %v", got, err)
			}
			_, stored := f.vals[sessionKeyPrefix+"sid"]
			if stored != (tc.alive || tc.wantErr) {
				t.Errorf("record kept = %v", stored)
			}
			if tc.alive && !tc.seenDown {
				if last := parseSeen(f.vals[seenKey("sid")]); time.Since(last) > 5*time.Second {
					t.Errorf("activity not recorded: %v", last)
				}
				if f.ttls[seenKey("sid")] != m.ttl {
					t.Errorf("activity TTL = %v", f.ttls[seenKey("sid")])
				}
			}
		})
	}
}

func TestIdleSettingCacheAndErrors(t *testing.T) {
	f := newFakeRedis()
	m, db, s := idleManager(t, f, "0")
	s.CreatedAt = time.Now().Add(-time.Hour)
	storeSession(t, f, "sid", s)
	idle := func() { f.vals[seenKey("sid")] = ago(time.Hour) }
	load := func() (*Session, error) { return m.Load(t.Context(), reqWithSession("sid")) }

	idle()
	if got, err := load(); got == nil || err != nil {
		t.Fatalf("off: %v, %v", got, err)
	}
	setIdle(t, db, "5")
	idle()
	if got, _ := load(); got == nil {
		t.Fatal("the cached setting was not used")
	}
	// An unreadable setting denies the request and keeps the session.
	m.ForgetIdleLimit()
	bad, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	m.SetIdleSource(func() *sql.DB { return bad })
	if got, err := load(); got != nil || err == nil {
		t.Fatalf("unreadable setting: %v, %v", got, err)
	}
	if _, ok := f.vals[sessionKeyPrefix+"sid"]; !ok {
		t.Fatal("unreadable setting deleted the session")
	}
	m.SetIdleSource(func() *sql.DB { return db })
	idle()
	if got, _ := load(); got != nil {
		t.Fatal("new limit not applied")
	}
}

func TestParseIdleMinutes(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"": 0, "0": 0, "-3": 0, "x": 0, "1": 5 * time.Minute, "5": 5 * time.Minute,
		" 60 ": time.Hour, "1440": 24 * time.Hour, "9999999": 24 * time.Hour,
	} {
		if got := parseIdleMinutes(in); got != want {
			t.Errorf("%q = %v, want %v", in, got, want)
		}
	}
}

func TestActivityWrittenOncePerMinute(t *testing.T) {
	f := newFakeRedis()
	m, _, s := idleManager(t, f, "0")
	storeSession(t, f, "sid", s)
	record := f.vals[sessionKeyPrefix+"sid"]
	recent := ago(30 * time.Second)
	f.vals[seenKey("sid")] = recent
	if _, err := m.Load(t.Context(), reqWithSession("sid")); err != nil {
		t.Fatal(err)
	}
	if f.vals[seenKey("sid")] != recent {
		t.Error("activity rewritten within a minute")
	}
	if f.vals[sessionKeyPrefix+"sid"] != record {
		t.Error("activity rewrote the session record")
	}
}

func TestPollingDoesNotExtendIdle(t *testing.T) {
	for path, active := range map[string]bool{
		"/admin/waf.json":                          false,
		"/admin/hosts/3/logs.json":                 false,
		"/admin/hosts/3/logs/stream":               false,
		"/app/tunnels/2/bandwidth.json?period=24h": false,
		"/admin/backups?auto=1":                    false,
		"/api/wg/status":                           false,
		"/static/js/live.js":                       false,
		"/admin/backups":                           true,
		"/admin/hosts?q=example":                   true,
	} {
		f := newFakeRedis()
		m, _, s := idleManager(t, f, "30")
		storeSession(t, f, "sid", s)
		before := ago(20 * time.Minute)
		f.vals[seenKey("sid")] = before
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(&http.Cookie{Name: "hpg_session", Value: "sid"})
		if got, err := m.Load(t.Context(), r); got == nil || err != nil {
			t.Fatalf("%s: %v, %v", path, got, err)
		}
		if moved := f.vals[seenKey("sid")] != before; moved != active {
			t.Errorf("%s: activity recorded = %v", path, moved)
		}
	}
}

func TestImpersonationTTL(t *testing.T) {
	f := newFakeRedis()
	m, _, s := idleManager(t, f, "0")
	m.ttl = 12 * time.Hour
	create := func(ns NewSession) (*Session, *http.Cookie) {
		t.Helper()
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header.Set("User-Agent", strings.Repeat("u", 400))
		got, err := m.Create(t.Context(), rec, r, ns)
		if err != nil {
			t.Fatal(err)
		}
		return got, rec.Result().Cookies()[0]
	}
	ns := NewSession{UserID: s.UserID, Email: idleEmail, Role: "client", Epoch: s.Epoch}
	check := func(got *Session, c *http.Cookie, want time.Duration) {
		t.Helper()
		if d := got.ExpiresAt.Sub(got.CreatedAt); d != want {
			t.Errorf("ExpiresAt after %v, want %v", d, want)
		}
		if d := f.ttls[sessionKeyPrefix+c.Value]; d != want {
			t.Errorf("redis TTL = %v, want %v", d, want)
		}
		if d := c.Expires.Sub(got.CreatedAt); d < want-time.Second || d > want {
			t.Errorf("cookie expires after %v, want %v", d, want)
		}
	}
	normal, c := create(ns)
	check(normal, c, 12*time.Hour)
	if normal.IP != "192.0.2.1" || len(normal.UserAgent) != 255 {
		t.Errorf("ip = %q, ua length = %d", normal.IP, len(normal.UserAgent))
	}
	ns.ImpersonatorUserID, ns.ImpersonatorEmail, ns.ImpersonatorEpoch = s.UserID, idleEmail, s.Epoch
	imp, c := create(ns)
	check(imp, c, time.Hour)
	if got, err := m.Load(t.Context(), reqWithSession(c.Value)); got == nil || err != nil {
		t.Fatalf("fresh impersonation: %v, %v", got, err)
	}
	m.ttl = 10 * time.Minute
	short, c := create(ns)
	check(short, c, 10*time.Minute)
	m.ttl = 12 * time.Hour

	// Minted for 12 hours by an older version: still over after one hour.
	old := *imp
	old.CreatedAt = time.Now().Add(-61 * time.Minute)
	old.ExpiresAt = old.CreatedAt.Add(12 * time.Hour)
	storeSession(t, f, "old", old)
	if got, err := m.Load(t.Context(), reqWithSession("old")); got != nil || err != nil {
		t.Fatalf("old impersonation: %v, %v", got, err)
	}
	if _, ok := f.vals[sessionKeyPrefix+"old"]; ok {
		t.Error("old impersonation kept")
	}
	old.CreatedAt = time.Now().Add(-30 * time.Minute)
	storeSession(t, f, "half", old)
	got, err := m.Load(t.Context(), reqWithSession("half"))
	if err != nil || got == nil || !got.ExpiresAt.Equal(got.CreatedAt.Add(time.Hour)) {
		t.Errorf("banner end time not capped: %v, %v", got, err)
	}
}
