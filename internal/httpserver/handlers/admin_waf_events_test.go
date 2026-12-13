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

func TestWAFClearEvents(t *testing.T) {
	const all = 3
	for _, tc := range []struct {
		name, role, form string
		userID           int64
		status, rows     int
	}{
		{"negative route", "admin", "route_id=-1", 2, http.StatusBadRequest, all},
		{"invalid route", "super_admin", "route_id=bad", 3, http.StatusBadRequest, all},
		{"overflowing route", "super_admin", "route_id=9223372036854775808", 3, http.StatusBadRequest, all},
		{"blank route", "super_admin", "route_id=", 3, http.StatusBadRequest, all},
		{"admin omitted route", "admin", "", 2, http.StatusForbidden, all},
		{"admin zero route", "admin", "route_id=0", 2, http.StatusForbidden, all},
		{"admin specific route", "admin", "route_id=1000", 2, http.StatusSeeOther, 2},
		{"restricted admin other route", "admin", "route_id=2000", 1, http.StatusForbidden, all},
		{"super admin omitted route", "super_admin", "", 3, http.StatusSeeOther, 0},
		{"super admin zero route", "super_admin", "route_id=0", 3, http.StatusSeeOther, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := scopedAdminSchemaDB(t)
			for _, stmt := range []string{
				"INSERT INTO users (id, role) VALUES (2, 'admin'), (3, 'super_admin')",
				"CREATE TABLE waf_events (route_id INTEGER)",
				"INSERT INTO waf_events (route_id) VALUES (1000), (2000), (NULL)",
			} {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			dbFunc := func() *sql.DB { return db }
			h := &AdminHandlers{
				WAFEvents:  wafevents.New(dbFunc),
				AdminScope: adminscope.New(dbFunc),
				Logger:     slog.Default(),
			}
			form, err := url.ParseQuery(tc.form)
			if err != nil {
				t.Fatal(err)
			}
			form.Set("csrf_token", "test-token")
			req := httptest.NewRequest(http.MethodPost, "/admin/waf/events/clear", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{
				UserID: tc.userID, Role: tc.role, CSRFToken: "test-token",
			}))
			resp := httptest.NewRecorder()
			middleware.VerifyCSRF(http.HandlerFunc(h.WAFClearEvents)).ServeHTTP(resp, req)
			if resp.Code != tc.status {
				t.Errorf("status = %d, want %d", resp.Code, tc.status)
			}
			var total, selected int
			err = db.QueryRow("SELECT COUNT(*), COUNT(CASE WHEN route_id = 1000 THEN 1 END) FROM waf_events").Scan(&total, &selected)
			if err != nil {
				t.Fatal(err)
			}
			wantSelected := 0
			if tc.rows == all {
				wantSelected = 1
			}
			if total != tc.rows || selected != wantSelected {
				t.Errorf("remaining events total = %d, selected route = %d; want %d, %d", total, selected, tc.rows, wantSelected)
			}
		})
	}
}
