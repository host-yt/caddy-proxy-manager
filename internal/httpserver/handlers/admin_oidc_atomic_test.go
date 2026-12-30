package handlers

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/oidc"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func readSetting(t *testing.T, db *sql.DB, key string) sql.NullString {
	t.Helper()
	var v sql.NullString
	_ = db.QueryRowContext(context.Background(), "SELECT value FROM settings WHERE `key` = ?", key).Scan(&v)
	return v
}

func restoreSetting(db *sql.DB, key string, prev sql.NullString) {
	ctx := context.Background()
	if prev.Valid {
		_ = saveSettingsTx(ctx, db, map[string]string{key: prev.String}, nil)
	} else {
		_, _ = db.ExecContext(ctx, "DELETE FROM settings WHERE `key` = ?", key)
	}
}

// A failing row must roll back the whole batch.
func TestSaveSettingsTxRollsBack(t *testing.T) {
	db := openTestDBHandlers(t)
	defer db.Close()
	prev := readSetting(t, db, "oidc.scopes")
	t.Cleanup(func() { restoreSetting(db, "oidc.scopes", prev) })
	_ = saveSettingsTx(context.Background(), db, map[string]string{"oidc.scopes": "before"}, nil)

	err := saveSettingsTx(context.Background(), db,
		map[string]string{"oidc.scopes": "after"},
		map[string]string{strings.Repeat("k", 200): "too long key"})
	if err == nil {
		t.Fatal("expected error for oversized key")
	}
	if got := readSetting(t, db, "oidc.scopes"); got.String != "before" {
		t.Fatalf("partial commit: oidc.scopes = %q", got.String)
	}
}

// An unencryptable client secret must leave every OIDC row untouched.
func TestSettingsOIDCSecretFailureWritesNothing(t *testing.T) {
	db := openTestDBHandlers(t)
	defer db.Close()
	prev := readSetting(t, db, "oidc.client_id")
	t.Cleanup(func() { restoreSetting(db, "oidc.client_id", prev) })
	_ = saveSettingsTx(context.Background(), db, map[string]string{"oidc.client_id": "old-id"}, nil)

	h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default()} // State nil => encrypt fails
	form := url.Values{"client_id": {"new-id"}, "client_secret": {"s3cret"}, "default_role": {"client"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/settings/oidc", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 1, Role: "super_admin"}))
	h.SettingsOIDC(httptest.NewRecorder(), req)

	if got := readSetting(t, db, "oidc.client_id"); got.String != "old-id" {
		t.Fatalf("client_id written despite secret failure: %q", got.String)
	}
}

func TestSettingsOIDCRequiresAvailableSSO(t *testing.T) {
	a, db := registerTestHandlers(t, "oidc-policy.db")
	h := &AdminHandlers{DB: a.DB, Logger: a.Logger, OIDC: &oidc.Service{DB: db}}
	const key = "oidc.password_login_disabled"
	packageExec(t, db, store.UpsertSettingSQL(), key, "0", 0)
	for _, tc := range []struct {
		enabled, redirect, want string
		cancelDiscovery         bool
	}{
		{"0", "https://panel.example/callback", "enabled OIDC", false},
		{"1", "", "redirect URL", false},
		{"1", "https:///callback", "redirect_url", false},
		{"1", "https://panel.example:65536/callback", "invalid port", false},
		{"1", "https://panel.example/callback#fragment", "redirect_url", false},
		{"1", "https://panel.example/callback", "successful OIDC discovery", true},
	} {
		form := url.Values{
			"enabled": {tc.enabled}, "issuer": {"https://issuer.example"}, "client_id": {"panel"},
			"redirect_url": {tc.redirect}, "password_login_disabled": {"1"},
		}
		r := portalPost("/admin/settings/oidc", form)
		ctx, cancel := context.WithCancel(r.Context())
		if tc.cancelDiscovery {
			cancel()
		}
		r = r.WithContext(middleware.ContextWithSession(ctx, &auth.Session{UserID: 1, Role: "super_admin"}))
		w := httptest.NewRecorder()
		h.SettingsOIDC(w, r)
		cancel()
		loc, err := w.Result().Location()
		if err != nil || !strings.Contains(loc.Query().Get("err"), tc.want) {
			t.Fatalf("want %q, got %v (%v)", tc.want, loc, err)
		}
		if readSetting(t, db, key).String != "0" || readSetting(t, db, "oidc.client_id").String == "panel" {
			t.Fatal("invalid SSO-only settings were saved")
		}
	}
}

// Discovery is independent of the client and redirect. Exercise the subsequent
// transactional gate without contacting an issuer.
func TestSSOOnlyRequiresLoginWithSavedSettings(t *testing.T) {
	a, db := registerTestHandlers(t, "oidc-login-proof.db")
	db.SetMaxOpenConns(1)
	ctx := t.Context()
	st := newLoginCSRFHandlers(t, "o").State
	h := &AdminHandlers{DB: a.DB, State: st, OIDC: &oidc.Service{DB: db, State: st}}
	const policy = "oidc.password_login_disabled"
	const callback = "https://panel.example/auth/oidc/callback"
	plain := map[string]string{
		"oidc.enabled": "1", "oidc.issuer": "https://issuer.example", "oidc.client_id": "panel",
		"oidc.redirect_url": callback, "oidc.scopes": "", policy: "0",
	}
	ct, err := st.Encrypt("original")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.saveOIDCSettings(ctx, db, plain, map[string]string{"oidc.client_secret": ct}); err != nil {
		t.Fatal(err)
	}
	cfg, err := h.OIDC.CurrentConfigForUI(ctx)
	if err != nil || cfg.LoginID == "" {
		t.Fatalf("load saved settings: %v", err)
	}
	reject := func(changes, secret map[string]string) {
		t.Helper()
		changes[policy] = "1"
		err := h.saveOIDCSettings(ctx, db, changes, secret)
		if err == nil || !strings.Contains(err.Error(), "sign in") {
			t.Fatalf("expected login requirement, got %v", err)
		}
		current, err := h.OIDC.CurrentConfigForUI(ctx)
		if err != nil || current != cfg || readSetting(t, db, policy).String != "0" {
			t.Fatalf("unproven changes were not rolled back: %v", err)
		}
	}
	reject(map[string]string{}, nil)
	packageExec(t, db, store.UpsertSettingSQL(), oidcVerifiedLogin, cfg.LoginID, 0)
	for key, value := range map[string]string{
		"oidc.issuer": "https://other.example", "oidc.client_id": "other",
		"oidc.redirect_url": callback + "/wrong", "oidc.scopes": "openid profile",
		"oidc.allow_unverified_email": "1", "oidc.auto_provision": "1", "oidc.client_secret": "",
	} {
		reject(map[string]string{key: value}, nil)
	}
	rotated, err := st.Encrypt("replacement")
	if err != nil {
		t.Fatal(err)
	}
	reject(map[string]string{}, map[string]string{"oidc.client_secret": rotated})
	reject(map[string]string{"oidc.client_secret": ct}, nil) // same stored bytes, no decryption
	plain[policy] = "1"
	plain["oidc.scopes"] = "openid email profile"
	plain["oidc.provider_name"] = "Work"
	if err := h.saveOIDCSettings(ctx, db, plain, nil); err != nil || readSetting(t, db, policy).String != "1" {
		t.Fatalf("verified settings with retained secret: %v", err)
	}
}

func TestOIDCProofRequiresSessionCreation(t *testing.T) {
	rdb := portalTestRedis(t)
	h, db := registerTestHandlers(t, "oidc-session-proof.db")
	h.RDB = rdb
	h.Sessions = auth.NewSessionManager(rdb, "hpg_session", true, "lax", time.Minute)
	h.Sessions.SetEpochSource(db)
	packageExec(t, db, "INSERT INTO users (id, email, password_hash, role) VALUES (7, 'user@example.com', 'x', 'admin')")
	ctx := context.WithValue(t.Context(), oidcLoginKey{}, "tested-config")
	req := httptest.NewRequest(http.MethodGet, "https://panel.example/auth/oidc/callback", nil)
	pending := httptest.NewRecorder()
	if !h.startLogin2FA(ctx, pending, req, 7, 0, 0, "user@example.com", "admin", "oidc") {
		t.Fatal("start OIDC challenge")
	}
	cookie := cookieNamed(pending, "hpg_2fa_pending")
	if cookie == nil {
		t.Fatal("missing challenge ticket")
	}
	req.AddCookie(cookie)
	pend, ok := h.readPending2FA(req)
	if !ok || pend.OIDCLoginID != "tested-config" || !h.consumePending2FA(req) {
		t.Fatal("pending challenge lost the tested configuration")
	}
	h.finalizeLoginAt(ctx, httptest.NewRecorder(), req, 7, 1, 0, "oidc", "sso")
	h.finalizeLoginAt(ctx, httptest.NewRecorder(), req, 7, 0, 0, "github", "sso")
	h.finalizeLoginAt(t.Context(), httptest.NewRecorder(), req, 7, 0, 0, "oidc", "sso")
	if readSetting(t, db, oidcVerifiedLogin).Valid {
		t.Fatal("pending, stale, unrelated or legacy login verified OIDC")
	}
	rec := httptest.NewRecorder()
	h.finalizeLoginAt(ctx, rec, req, 7, 0, 0, "oidc", "sso")
	if cookieNamed(rec, "hpg_session") == nil || readSetting(t, db, oidcVerifiedLogin).String != "tested-config" {
		t.Fatal("completed OIDC login did not record the configuration used")
	}
}
