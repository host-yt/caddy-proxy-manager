package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// Bulk disable must queue a push for fan-out peers, not only the anchor node:
// a peer that is never rebuilt keeps serving the disabled host.
func TestBulkDisableQueuesFanOutPeers(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	db := hostsR14DB(t)
	db.SetMaxOpenConns(1) // as store.Open does for SQLite: the resync and push goroutines otherwise hit SQLITE_BUSY
	for _, s := range []string{
		`CREATE TABLE route_node_assignments (route_id INTEGER, node_id INTEGER)`,
		`CREATE TABLE node_push_pending (node_id INTEGER PRIMARY KEY, seq INTEGER,
		   pushed_seq INTEGER DEFAULT 0, attempts INTEGER DEFAULT 0, last_error TEXT,
		   requested_at TIMESTAMP, next_attempt_at TIMESTAMP)`,
		`INSERT INTO caddy_nodes (id, name) VALUES (2, 'edge2')`,
		`INSERT INTO route_node_assignments (route_id, node_id) VALUES (10, 1), (10, 2)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	h := hostsR14Handlers(db)

	form := url.Values{"action": {"disable"}, "ids": {"10"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/hosts/bulk", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(middleware.ContextWithSession(req.Context(),
		&auth.Session{UserID: 3, Role: "super_admin"}))
	h.HostsBulk(httptest.NewRecorder(), req)

	deadline := time.Now().Add(3 * time.Second)
	for {
		var n int
		_ = db.QueryRow(`SELECT COUNT(*) FROM node_push_pending WHERE node_id = 2`).Scan(&n)
		if n == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no push queued for the fan-out peer of a bulk-disabled route")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Bulk retry_ssl must not move a disabled route (e.g. an NPM host imported
// disabled) into pending_ssl, a serving status.
func TestBulkRetrySSLSkipsDisabled(t *testing.T) {
	db := hostsR14DB(t)
	if _, err := db.Exec(`UPDATE routes SET status='disabled' WHERE id=10`); err != nil {
		t.Fatal(err)
	}
	h := hostsR14Handlers(db)
	form := url.Values{"action": {"retry_ssl"}, "ids": {"10"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/hosts/bulk", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(middleware.ContextWithSession(req.Context(),
		&auth.Session{UserID: 3, Role: "super_admin"}))
	h.HostsBulk(httptest.NewRecorder(), req)
	var status string
	if err := db.QueryRow("SELECT status FROM routes WHERE id=10").Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "disabled" {
		t.Errorf("status = %q, want disabled", status)
	}
}
