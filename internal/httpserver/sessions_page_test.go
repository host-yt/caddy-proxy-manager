package httpserver

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/config"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/handlers"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

type sessionsFixture struct {
	t        *testing.T
	srv      *Server
	db       *sql.DB
	sessions *auth.Manager
}

type browser struct {
	cookie *http.Cookie
	csrf   string
	hash   string
}

func newSessionsFixture(t *testing.T) *sessionsFixture {
	t.Helper()
	addr := os.Getenv("HPG_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("HPG_TEST_REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = rdb.Close() })
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	// High ids: other packages share this Redis and use small ones.
	for _, q := range []string{
		`INSERT INTO resellers (id, name, slug) VALUES (1, 'Partner', 'partner')`,
		`INSERT INTO users (id, email, password_hash, role, is_restricted, reseller_id) VALUES
			(9100001, 'client@example.test', 'x', 'client', 0, NULL),
			(9100002, 'support@example.test', 'x', 'support', 0, NULL),
			(9100003, 'reseller@example.test', 'x', 'reseller', 0, 1),
			(9100004, 'staff@example.test', 'x', 'admin', 1, NULL),
			(9100005, 'admin@example.test', 'x', 'admin', 0, NULL),
			(9100006, 'boss@example.test', 'x', 'super_admin', 0, NULL)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	state, err := installstate.New(t.TempDir(), strings.Repeat("x", 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Save(&installstate.State{Installed: true}); err != nil {
		t.Fatal(err)
	}
	adminTpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	appTpls, err := view.LoadAppTemplates()
	if err != nil {
		t.Fatal(err)
	}
	dbf := func() *sql.DB { return db }
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sm := auth.NewSessionManager(rdb, "hpg_session", false, "lax", 12*time.Hour)
	sm.SetEpochSource(db)
	sm.SetIdleSource(dbf)
	adminH := &handlers.AdminHandlers{DB: dbf, Logger: logger, Templates: adminTpls, Sessions: sm}
	clientH := &handlers.ClientHandlers{DB: dbf, Logger: logger, Templates: appTpls, Sessions: sm}
	srv := New(Deps{
		Config:       &config.Config{App: config.AppConfig{Env: "development"}},
		InstallState: state, Wizard: &handlers.Wizard{State: state}, Sessions: sm, Logger: logger,
		Auth:  &handlers.AuthHandlers{DB: dbf, Logger: logger, Sessions: sm},
		Admin: adminH, Client: clientH,
		SessionList: &handlers.SessionsHandlers{Sessions: sm, Admin: adminH, Client: clientH, Logger: logger},
	})
	return &sessionsFixture{t: t, srv: srv, db: db, sessions: sm}
}

func (f *sessionsFixture) signIn(ns auth.NewSession, agent string) browser {
	f.t.Helper()
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	r.Header.Set("User-Agent", agent)
	s, err := f.sessions.Create(f.t.Context(), rec, r, ns)
	if err != nil {
		f.t.Fatal(err)
	}
	c := rec.Result().Cookies()[0]
	r.AddCookie(c)
	f.t.Cleanup(func() { _ = f.sessions.Destroy(context.Background(), httptest.NewRecorder(), r) })
	sum := sha256.Sum256([]byte("hpg:sess2:" + c.Value))
	return browser{cookie: c, csrf: s.CSRFToken, hash: hex.EncodeToString(sum[:])}
}

func (f *sessionsFixture) do(b browser, method, path string, form url.Values) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.AddCookie(b.cookie)
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, r)
	return rec
}

func (f *sessionsFixture) signedOut(b browser, path string) bool {
	f.t.Helper()
	rec := f.do(b, http.MethodGet, path, nil)
	return rec.Code == http.StatusSeeOther && rec.Header().Get("Location") == "/auth/login"
}

func location(t *testing.T, rec *httptest.ResponseRecorder) url.Values {
	t.Helper()
	u, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusSeeOther {
		t.Fatalf("status %d, location %q", rec.Code, rec.Header().Get("Location"))
	}
	return u.Query()
}

func TestSessionsPageRoles(t *testing.T) {
	f := newSessionsFixture(t)
	users := []struct {
		name string
		ns   auth.NewSession
	}{
		{"client", auth.NewSession{UserID: 9100001, Email: "client@example.test", Role: "client"}},
		{"support", auth.NewSession{UserID: 9100002, Email: "support@example.test", Role: "support"}},
		{"reseller", auth.NewSession{UserID: 9100003, Email: "reseller@example.test", Role: "reseller", ResellerID: 1}},
		{"restricted", auth.NewSession{UserID: 9100004, Email: "staff@example.test", Role: "admin", Restricted: true}},
		{"admin", auth.NewSession{UserID: 9100005, Email: "admin@example.test", Role: "admin"}},
		{"super_admin", auth.NewSession{UserID: 9100006, Email: "boss@example.test", Role: "super_admin"}},
	}
	for i, u := range users {
		t.Run(u.name, func(t *testing.T) {
			f.t = t
			page := "/admin/sessions"
			if u.ns.Role == "client" {
				page = "/app/sessions"
			}
			a := f.signIn(u.ns, "Laptop<b>")
			b := f.signIn(u.ns, "Phone")
			foreign := f.signIn(users[(i+1)%len(users)].ns, "Stranger")
			foreignPage := "/admin/sessions"
			if (i+1)%len(users) == 0 {
				foreignPage = "/app/sessions"
			}

			rec := f.do(a, http.MethodGet, page, nil)
			body := rec.Body.String()
			if rec.Code != http.StatusOK {
				t.Fatalf("page: %d %s", rec.Code, body)
			}
			for _, want := range []string{"Laptop&lt;b&gt;", "Phone", "This session", b.hash} {
				if !strings.Contains(body, want) {
					t.Errorf("page lacks %q", want)
				}
			}
			for what, bad := range map[string]string{
				"own cookie": a.cookie.Value, "other cookie": b.cookie.Value, "foreign cookie": foreign.cookie.Value,
				"foreign session": foreign.hash, "foreign browser": "Stranger", "revoke form for itself": a.hash,
			} {
				if strings.Contains(body, bad) {
					t.Errorf("page contains %s", what)
				}
			}
			accountPage := strings.TrimSuffix(page, "sessions") + "account"
			if rec := f.do(a, http.MethodGet, accountPage, nil); !strings.Contains(rec.Body.String(), `href="`+page+`"`) {
				t.Errorf("account page has no link to the sessions (%d)", rec.Code)
			}

			if rec := f.do(a, http.MethodPost, page+"/revoke", url.Values{"session": {b.hash}}); rec.Code != http.StatusForbidden {
				t.Errorf("missing CSRF token: %d", rec.Code)
			}
			revoke := func(hash string) url.Values {
				return location(t, f.do(a, http.MethodPost, page+"/revoke", url.Values{"csrf_token": {a.csrf}, "session": {hash}}))
			}
			if got := revoke(foreign.hash).Get("err"); got != "Session not found." {
				t.Errorf("foreign session: %q", got)
			}
			if got := revoke(strings.Repeat("0", 64)).Get("err"); got != "Session not found." {
				t.Errorf("unknown session: %q", got)
			}
			if got := revoke(a.hash).Get("err"); !strings.Contains(got, "Sign out") {
				t.Errorf("current session: %q", got)
			}
			if f.signedOut(b, page) {
				t.Fatal("refused requests ended a session")
			}
			if got := revoke(b.hash); got.Get("flash") == "" || got.Get("err") != "" {
				t.Errorf("own session: %v", got)
			}
			if !f.signedOut(b, page) {
				t.Error("ended session still works")
			}

			c := f.signIn(u.ns, "Tablet")
			got := location(t, f.do(a, http.MethodPost, page+"/revoke-others", url.Values{"csrf_token": {a.csrf}}))
			if got.Get("flash") != "Other sessions ended: 1." {
				t.Errorf("revoke others: %v", got)
			}
			if !f.signedOut(c, page) || f.signedOut(a, page) || f.signedOut(foreign, foreignPage) {
				t.Error("revoke others must end only the user's other sessions")
			}

			var n int
			if err := f.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE user_id = ? AND action IN ('session.revoke', 'session.revoke_others')`,
				u.ns.UserID).Scan(&n); err != nil || n != 2 {
				t.Errorf("audit rows = %d, err = %v", n, err)
			}
		})
	}
}

func TestSessionsPageImpersonation(t *testing.T) {
	f := newSessionsFixture(t)
	client := auth.NewSession{UserID: 9100001, Email: "client@example.test", Role: "client"}
	imp := client
	imp.ImpersonatorUserID, imp.ImpersonatorEmail = 9100006, "boss@example.test"
	own := f.signIn(client, "ClientBrowser")
	support := f.signIn(imp, "BossBrowser")
	boss := f.signIn(auth.NewSession{UserID: 9100006, Email: "boss@example.test", Role: "super_admin"}, "BossOther")

	body := f.do(own, http.MethodGet, "/app/sessions", nil).Body.String()
	if !strings.Contains(body, "Support access") || !strings.Contains(body, support.hash) {
		t.Error("client does not see the support session")
	}
	if strings.Contains(body, "boss@example.test") || strings.Contains(body, "BossBrowser") {
		t.Error("client sees who the admin is")
	}
	body = f.do(boss, http.MethodGet, "/admin/sessions", nil).Body.String()
	if !strings.Contains(body, "Impersonating") || !strings.Contains(body, "client@example.test") || strings.Contains(body, "ClientBrowser") {
		t.Error("admin list must show the impersonation and nothing else of the client")
	}
	body = f.do(support, http.MethodGet, "/app/sessions", nil).Body.String()
	if !strings.Contains(body, "Ends at") || strings.Contains(body, `action="/app/sessions/`) || strings.Contains(body, "BossOther") {
		t.Error("impersonated page: want the end time and no actions")
	}
	for _, path := range []string{"/app/sessions/revoke", "/app/sessions/revoke-others"} {
		if rec := f.do(support, http.MethodPost, path, url.Values{"csrf_token": {support.csrf}, "session": {own.hash}}); rec.Code != http.StatusForbidden {
			t.Errorf("%s while impersonating: %d", path, rec.Code)
		}
	}
	location(t, f.do(own, http.MethodPost, "/app/sessions/revoke", url.Values{"csrf_token": {own.csrf}, "session": {support.hash}}))
	if !f.signedOut(support, "/app") {
		t.Error("client could not end the support session")
	}
	// The admin's row records the end; the client's row does not name the admin.
	var meta string
	if err := f.db.QueryRow(`SELECT meta FROM audit_log WHERE action = 'admin.impersonate.end' AND user_id = 9100006 AND entity_id = '9100001'`).
		Scan(&meta); err != nil || !strings.Contains(meta, "ended_by_client") {
		t.Errorf("impersonation end: %q, %v", meta, err)
	}
	var traced int
	if err := f.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'admin.impersonate.end' AND user_id = 9100006
		AND (ip IS NOT NULL OR user_agent IS NOT NULL)`).Scan(&traced); err != nil || traced != 0 {
		t.Errorf("the admin's row carries the client's address or browser: %d, %v", traced, err)
	}
	if err := f.db.QueryRow(`SELECT meta FROM audit_log WHERE action = 'session.revoke' AND user_id = 9100001`).
		Scan(&meta); err != nil || !strings.Contains(meta, `"impersonation":1`) || strings.Contains(meta, "9100006") {
		t.Errorf("revoke: %q, %v", meta, err)
	}
}

func TestSessionsPageRateLimit(t *testing.T) {
	f := newSessionsFixture(t)
	b := f.signIn(auth.NewSession{UserID: 9100001, Email: "client@example.test", Role: "client"}, "x")
	rdb := redis.NewClient(&redis.Options{Addr: os.Getenv("HPG_TEST_REDIS_ADDR")})
	t.Cleanup(func() { _ = rdb.Close() })
	deps := f.srv.deps
	deps.RDB = rdb
	srv := New(deps)
	const ip = "198.51.100.77"
	_ = rdb.Del(t.Context(), "hpg:rl:sessions:"+ip).Err()
	t.Cleanup(func() { _ = rdb.Del(context.Background(), "hpg:rl:sessions:"+ip).Err() })
	get := func(addr string) int {
		r := httptest.NewRequest(http.MethodGet, "/app/sessions", nil)
		r.RemoteAddr = addr + ":1234"
		r.AddCookie(b.cookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		return rec.Code
	}
	for i := range sessionListPerMin {
		if code := get(ip); code != http.StatusOK {
			t.Fatalf("request %d: %d", i+1, code)
		}
	}
	if code := get(ip); code != http.StatusTooManyRequests {
		t.Errorf("over the limit: %d", code)
	}
	// Another address keeps its own budget, so a thief cannot block the owner.
	if code := get("198.51.100.78"); code != http.StatusOK {
		t.Errorf("other address: %d", code)
	}
	_ = rdb.Del(t.Context(), "hpg:rl:sessions:198.51.100.78").Err()
}

func TestSettingsSessionIdle(t *testing.T) {
	f := newSessionsFixture(t)
	boss := f.signIn(auth.NewSession{UserID: 9100006, Email: "boss@example.test", Role: "super_admin"}, "x")
	admin := f.signIn(auth.NewSession{UserID: 9100005, Email: "admin@example.test", Role: "admin"}, "x")
	post := func(b browser, v string) *httptest.ResponseRecorder {
		return f.do(b, http.MethodPost, "/admin/settings/session", url.Values{"csrf_token": {b.csrf}, "idle_minutes": {v}})
	}
	stored := func() (v string) {
		_ = f.db.QueryRow("SELECT value FROM settings WHERE `key` = ?", auth.IdleSettingKey).Scan(&v)
		return v
	}
	if rec := post(admin, "30"); rec.Code != http.StatusForbidden || stored() != "" {
		t.Errorf("admin: %d, stored %q", rec.Code, stored())
	}
	for _, v := range []string{"", "4", "-1", "1441", "x", "5.5"} {
		if got := location(t, post(boss, v)); got.Get("err") == "" || stored() != "" {
			t.Errorf("%q accepted: %v", v, got)
		}
	}
	for _, v := range []string{"5", "1440", "0", "30"} {
		if got := location(t, post(boss, v)); got.Get("flash") == "" || stored() != v {
			t.Errorf("%q: %v, stored %q", v, got, stored())
		}
	}
	if body := f.do(boss, http.MethodGet, "/admin/settings", nil).Body.String(); !strings.Contains(body, `max="1440" required value="30"`) {
		t.Error("settings page does not show the stored value")
	}
}
