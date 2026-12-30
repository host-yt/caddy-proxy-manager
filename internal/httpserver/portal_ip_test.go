package httpserver

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net"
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
	"github.com/host-yt/caddy-proxy-manager/internal/domain/portal"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/handlers"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func portalIPServer(t *testing.T, rdb *redis.Client) (*Server, *sql.DB) {
	t.Helper()
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "portal.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, q := range []string{
		"INSERT INTO node_groups (id, name) VALUES (1, 'group1')",
		`INSERT INTO caddy_nodes (name, api_url, node_group_id, wg_ip, approved_at, is_enabled)
		 VALUES ('edge1', 'http://n1:2019', 1, '10.66.0.2', CURRENT_TIMESTAMP, 1),
		        ('edge2', 'http://n2:2019', 1, '10.66.0.3', NULL, 1)`,
		`INSERT INTO users (email, password_hash, role, is_active) VALUES ('portal-ip@example.com', 'x', 'client', 0)`,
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
	dbf := func() *sql.DB { return db }
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authH := &handlers.AuthHandlers{DB: dbf, RDB: rdb, Logger: logger}
	return New(Deps{
		Config:       &config.Config{App: config.AppConfig{TrustedProxies: []string{"172.18.0.0/16"}}},
		InstallState: state,
		Wizard:       &handlers.Wizard{State: state},
		Sessions:     &auth.Manager{},
		Logger:       logger,
		RDB:          rdb,
		Auth:         authH,
		Portal:       &handlers.PortalHandlers{DB: dbf, RDB: rdb, Portal: portal.New(dbf), Logger: logger, Auth: authH},
	}), db
}

func TestPortalMeshPeerScope(t *testing.T) {
	s, db := portalIPServer(t, nil)
	if _, err := db.Exec("INSERT OR REPLACE INTO settings (`key`, value) VALUES ('wireguard.subnet', '172.29.4.0/24')"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE caddy_nodes SET wg_ip = REPLACE(wg_ip, '10.66.0.', '172.29.4.')"); err != nil {
		t.Fatal(err)
	}
	probe := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Visitor", security.ClientIP(r))
	}
	s.mux.Get("/hpg-portal/peer", probe)
	s.mux.Get("/peer", probe)
	const visitor = "203.0.113.17"
	check := func(path, peer, want string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = peer + ":3210"
		r.Header.Add("X-Forwarded-For", "192.0.2.3")
		r.Header.Add("X-Forwarded-For", visitor+":4555")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if got := w.Header().Get("Visitor"); got != want {
			t.Errorf("%s via %s: got %q, want %q", path, peer, got, want)
		}
	}
	check("/hpg-portal/peer", "172.29.4.2", visitor)
	check("/hpg-portal/peer", "172.29.4.3", "172.29.4.3")
	check("/hpg-portal/peer", "172.29.4.4", "172.29.4.4")
	// With no idle connections, each SQL call would close a connection.
	db.SetMaxIdleConns(0)
	before := db.Stats().MaxIdleClosed
	check("/hpg-portal/peer", "192.0.2.9", "192.0.2.9")
	if db.Stats().MaxIdleClosed != before {
		t.Fatal("off-mesh peer triggered a database lookup with a warm subnet cache")
	}
	db.SetMaxIdleConns(2)
	check("/peer", "172.29.4.2", "172.29.4.2")
	check("/peer", "172.18.0.5", visitor)
	if _, err := db.Exec("UPDATE caddy_nodes SET is_enabled = 0"); err != nil {
		t.Fatal(err)
	}
	check("/hpg-portal/peer", "172.29.4.2", "172.29.4.2")
}

func TestPortalSubnetRefresh(t *testing.T) {
	_, db := portalIPServer(t, nil)
	var cache portalSubnetCache
	node := net.ParseIP("10.66.0.2")
	if !cache.contains(db, node) {
		t.Fatal("default WireGuard node outside mesh")
	}
	if _, err := db.Exec("INSERT OR REPLACE INTO settings (`key`, value) VALUES ('wireguard.subnet', 'invalid')"); err != nil {
		t.Fatal(err)
	}
	cache.until = time.Time{}
	if cache.contains(db, node) {
		t.Fatal("invalid subnet retained trust in the default mesh")
	}
}

func TestPortalMeshVisitorLimits(t *testing.T) {
	addr := os.Getenv("HPG_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("HPG_TEST_REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	s, _ := portalIPServer(t, rdb)
	const node, a, b = "10.66.0.2", "203.0.113.211", "203.0.113.212"
	const email = "portal-ip@example.com"
	ctx := context.Background()
	emailHash := fmt.Sprintf("%x", sha256.Sum256([]byte(email)))
	emailKey := "hpg:login:fail:email:" + emailHash
	visitorKey := func(ip string) string {
		return "hpg:login:fail:" + security.AuthIPKey(ip) + ":" + emailHash
	}
	keys := make([]string, 1, 7)
	keys[0] = emailKey
	for _, ip := range []string{node, a, b} {
		keys = append(keys, "hpg:rl:unauth-post:"+ip, visitorKey(ip))
	}
	if err := rdb.Del(ctx, keys...).Err(); err != nil {
		t.Fatal(err)
	}
	defer rdb.Del(ctx, keys...)
	login := func(visitor string, want int) {
		t.Helper()
		form := url.Values{"email": {email}, "password": {"wrong"}, "csrf_token": {"token"}}
		r := httptest.NewRequest(http.MethodPost, "https://app.example/hpg-portal/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: "hpg_portal_csrf", Value: "token"})
		r.RemoteAddr = node + ":3210"
		r.Header.Set("X-Forwarded-For", visitor)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("visitor %s: got %d, want %d", visitor, w.Code, want)
		}
	}
	for range 10 {
		login(a, http.StatusUnauthorized)
	}
	login(a, http.StatusTooManyRequests)
	login(b, http.StatusUnauthorized)
	checkCount := func(key string, want int) {
		t.Helper()
		if n, err := rdb.Get(ctx, key).Int(); err != nil || n != want {
			t.Fatalf("%s count %d, want %d: %v", key, n, want, err)
		}
	}
	checkCount("hpg:rl:unauth-post:"+b, 1)
	checkCount(visitorKey(a), 10)
	checkCount(visitorKey(b), 1)
	checkCount(emailKey, 11)
}
