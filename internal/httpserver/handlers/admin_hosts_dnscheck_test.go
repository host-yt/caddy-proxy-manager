package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestHostsCheckDNSPlacementGrants(t *testing.T) {
	h := newPlacementTestHandler(t)
	for _, q := range []string{
		`INSERT INTO users (id, role, is_restricted) VALUES (4, 'admin', 1)`,
		`CREATE TABLE admin_client_scope (admin_user_id INTEGER, client_id INTEGER)`,
		`CREATE TABLE caddy_nodes (id INTEGER PRIMARY KEY, node_group_id INTEGER, name TEXT,
			public_ip TEXT, public_hostname TEXT, approved_at TEXT, is_enabled INTEGER)`,
		`INSERT INTO caddy_nodes VALUES
			(11, 1, 'granted', '192.0.2.1', '192.0.2.101', 'approved', 1),
			(22, 2, 'ungranted', '192.0.2.2', '192.0.2.102', 'approved', 1)`,
	} {
		if _, err := h.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	reseller := &auth.Session{UserID: 1, Role: "admin", ResellerID: 10}
	noPackage := &auth.Session{UserID: 2, Role: "admin", ResellerID: 20}
	super := &auth.Session{UserID: 3, Role: "super_admin"}
	restricted := &auth.Session{UserID: 4, Role: "admin", Restricted: true}
	for _, tc := range []struct {
		name, params string
		sess         *auth.Session
		status       int
		ip, hostname string
	}{
		{"granted group takes precedence", "group_id=1&node_id=22", reseller, http.StatusOK, "192.0.2.1", "192.0.2.101"},
		{"granted legacy node", "node_id=11", reseller, http.StatusOK, "192.0.2.1", "192.0.2.101"},
		{"ungranted group takes precedence", "group_id=2&node_id=11", reseller, http.StatusForbidden, "", ""},
		{"ungranted legacy node", "node_id=22", reseller, http.StatusNotFound, "", ""},
		{"missing legacy node", "node_id=99", reseller, http.StatusNotFound, "", ""},
		{"reseller without package", "group_id=1", noPackage, http.StatusForbidden, "", ""},
		{"restricted admin", "node_id=11", restricted, http.StatusNotFound, "", ""},
		{"platform admin", "group_id=2", super, http.StatusOK, "192.0.2.2", "192.0.2.102"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A literal address exercises the helper without relying on external DNS.
			req := httptest.NewRequest(http.MethodGet, "/admin/hosts/check-dns?domain=192.0.2.1&"+tc.params, nil)
			req = req.WithContext(middleware.ContextWithSession(req.Context(), tc.sess))
			rec := httptest.NewRecorder()
			h.HostsCheckDNS(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d; response: %s", rec.Code, tc.status, rec.Body)
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if tc.status != http.StatusOK {
				for _, key := range []string{"expected_ip", "expected_ips", "node_hostname", "resolved"} {
					if _, ok := body[key]; ok {
						t.Errorf("denial includes %q", key)
					}
				}
				return
			}
			if !reflect.DeepEqual(body["expected_ips"], []any{tc.ip}) || body["node_hostname"] != tc.hostname {
				t.Errorf("unexpected placement metadata: %v", body)
			}
		})
	}
}

func TestExpandNodeAddrs(t *testing.T) {
	lookup := func(_ context.Context, h string) ([]string, error) {
		return map[string][]string{"proxy.example.com": {"42.119.12.119"}}[h], nil
	}
	got := expandNodeAddrs(context.Background(), lookup, []string{"1.2.3.4", "proxy.example.com"}, "")
	if want := []string{"1.2.3.4", "42.119.12.119"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	got = expandNodeAddrs(context.Background(), lookup, nil, "proxy.example.com")
	if !reflect.DeepEqual(got, []string{"42.119.12.119"}) {
		t.Fatalf("hostname only: got %v", got)
	}
}
