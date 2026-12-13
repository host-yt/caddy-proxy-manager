package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func TestAPIKeyCreateLimits(t *testing.T) {
	ctx := context.Background()
	prev := store.Driver()
	t.Cleanup(func() { store.SetDriver(prev) })
	db, err := store.Open(ctx, "sqlite3", sqlitetest.MigratedCopy(t, "keys.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`INSERT INTO users (id, email, password_hash, role) VALUES
		(1, 'admin@example.test', 'x', 'super_admin'), (2, 'client@example.test', 'x', 'client')`); err != nil {
		t.Fatal(err)
	}

	// Simulate the database refusing to persist a requested restriction.
	if _, err := db.Exec(`CREATE TRIGGER reject_test_key_restriction BEFORE INSERT ON api_keys
		WHEN (NEW.name = 'reject-cap' AND NEW.rate_limit_rpm IS NOT NULL)
		  OR (NEW.name = 'reject-expiry' AND NEW.expires_at IS NOT NULL)
		BEGIN SELECT RAISE(ABORT, 'restriction write rejected'); END`); err != nil {
		t.Fatal(err)
	}

	admin := editFormHandlers(t, db)
	appTemplates, err := view.LoadAppTemplates()
	if err != nil {
		t.Fatal(err)
	}
	client := &ClientHandlers{DB: admin.DB, Templates: appTemplates, Logger: admin.Logger}
	keyPattern := regexp.MustCompile(`hpg_[A-Za-z0-9_-]{8}_[A-Za-z0-9_-]{43}`)
	for _, tc := range []struct {
		name, days, rpm, wantError string
		client                     bool
		wantExpiry                 bool
		wantRPM                    int64
	}{
		{name: "admin-limited", days: "7", rpm: "60", wantExpiry: true, wantRPM: 60},
		{name: "client-limited", days: "7", client: true, wantExpiry: true},
		{name: "admin-unlimited", days: "0"},
		{name: "reject-cap", days: "7", rpm: "60", wantError: "create failed"},
		{name: "reject-expiry", days: "7", client: true, wantError: "create failed"},
		{name: "invalid-cap", days: "7", rpm: "invalid", wantError: "rate_limit_rpm out of range"},
		{name: "invalid-expiry", days: "invalid", client: true, wantError: "expires_days must be 0..3650"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{"name": {tc.name}, "expires_days": {tc.days}, "scope_admin_read": {"1"}}
			if tc.rpm != "" {
				form.Set("rate_limit_rpm", tc.rpm)
			}
			path, create := "/admin/api-keys", admin.APIKeysCreate
			sess := &auth.Session{UserID: 1, Role: "super_admin"}
			if tc.client {
				path, create = "/app/api-keys", client.APIKeysCreate
				sess = &auth.Session{UserID: 2, Role: "client"}
			}
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			create(rec, req.WithContext(middleware.ContextWithSession(ctx, sess)))

			key := keyPattern.FindString(rec.Body.String())
			var expiry sql.NullTime
			var rpm sql.NullInt64
			rowErr := db.QueryRow(`SELECT expires_at, rate_limit_rpm FROM api_keys WHERE name=?`, tc.name).Scan(&expiry, &rpm)
			if tc.wantError != "" {
				location, err := url.Parse(rec.Header().Get("Location"))
				if err != nil || rec.Code != http.StatusSeeOther || location.Path != path || location.Query().Get("err") != tc.wantError {
					t.Fatalf("expected redirect with %q, got status %d", tc.wantError, rec.Code)
				}
				if key != "" || !errors.Is(rowErr, sql.ErrNoRows) {
					t.Fatalf("failed issuance disclosed a key or left a row: disclosed=%t, query error=%v", key != "", rowErr)
				}
				return
			}
			if rec.Code != http.StatusOK || key == "" || rowErr != nil {
				t.Fatalf("issuance failed: status=%d, disclosed=%t, query error=%v", rec.Code, key != "", rowErr)
			}
			if expiry.Valid != tc.wantExpiry || rpm.Valid != (tc.wantRPM != 0) || rpm.Int64 != tc.wantRPM {
				t.Fatalf("unexpected stored limits: expiry=%v, rpm=%v", expiry, rpm)
			}
			if tc.wantExpiry {
				want := time.Now().UTC().AddDate(0, 0, 7)
				if delta := expiry.Time.Sub(want); delta < -time.Minute || delta > time.Minute {
					t.Fatalf("expiration differs from seven days by %v", delta)
				}
			}
		})
	}
}
