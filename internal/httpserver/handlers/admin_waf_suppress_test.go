package handlers

import (
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/wafevents"
)

func TestWAFSuppressRuleScope(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, stmt := range []string{
		`INSERT INTO users (id, email, password_hash, role, is_restricted)
		  VALUES (2, 'admin@example.com', 'x', 'admin', 0),
		         (3, 'restricted@example.com', 'x', 'admin', 1),
		         (4, 'super@example.com', 'x', 'super_admin', 0)`,
		`INSERT INTO admin_client_scope (admin_user_id, client_id) VALUES (3, 1)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	dbf := func() *sql.DB { return db }
	platform := &auth.Session{UserID: 2, Role: "admin"}
	restricted := &auth.Session{UserID: 3, Role: "admin", Restricted: true}
	super := &auth.Session{UserID: 4, Role: "super_admin"}
	const noWrite = -1
	for _, tc := range []struct {
		name, selector string
		sess           *auth.Session
		noScopeService bool
		wantStatus     int
		wantRoute      int64 // 0 for NULL, noWrite for no row
	}{
		{"invalid negative selector", "-1", platform, false, 303, noWrite},
		{"invalid text selector", "invalid", super, false, 303, noWrite},
		{"invalid large selector", "9223372036854775808", super, false, 303, noWrite},
		{"global denied", "0", platform, false, 303, noWrite},
		{"global denied without scope service", "", platform, true, 303, noWrite},
		{"global by omission", "", super, false, 303, 0},
		{"global by zero", "0", super, false, 303, 0},
		{"authorized route", "7", restricted, false, 303, 7},
		{"unauthorized route", "99", restricted, false, 403, noWrite},
		{"route denied without scope service", "7", restricted, true, 403, noWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &AdminHandlers{WAFEvents: wafevents.New(dbf), Logger: slog.Default()}
			if !tc.noScopeService {
				h.AdminScope = adminscope.New(dbf)
			}
			form := url.Values{"rule_id": {"942100"}, "reason": {tc.name}}
			if tc.selector != "" {
				form.Set("route_id", tc.selector)
			}
			req := httptest.NewRequest(http.MethodPost, "/admin/waf/suppress", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(middleware.ContextWithSession(req.Context(), tc.sess))
			rr := httptest.NewRecorder()
			h.WAFSuppressRule(rr, req)
			if rr.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rr.Code, tc.wantStatus)
			}

			var routeID sql.NullInt64
			err := db.QueryRow("SELECT route_id FROM waf_rule_suppressions WHERE reason = ?", tc.name).Scan(&routeID)
			if tc.wantRoute == noWrite {
				if err != sql.ErrNoRows {
					t.Fatalf("expected no suppression, got route %+v, err %v", routeID, err)
				}
				return
			}
			want := sql.NullInt64{Int64: tc.wantRoute, Valid: tc.wantRoute > 0}
			if err != nil || routeID != want {
				t.Fatalf("stored route = %+v, err = %v; want %+v", routeID, err, want)
			}
		})
	}
}
