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

func TestSaveOIDCSettingsRequiresVerifiedSecretEnvelope(t *testing.T) {
	_, db := registerTestHandlers(t, "oidc-settings.db")
	state := newLoginCSRFHandlers(t, "s").State
	h := &AdminHandlers{OIDC: &oidc.Service{DB: db, State: state}}
	ctx := t.Context()
	encrypt := func() string {
		t.Helper()
		ct, err := state.Encrypt("test-client-secret")
		if err != nil {
			t.Fatal(err)
		}
		return ct
	}
	original := encrypt()
	if err := saveSettingsTx(ctx, db, map[string]string{
		"oidc.enabled":                 "1",
		"oidc.issuer":                  "https://issuer.example",
		"oidc.client_id":               "panel",
		"oidc.redirect_url":            "https://panel.example/auth/oidc/callback",
		"oidc.password_login_disabled": "0",
	}, map[string]string{"oidc.client_secret": original}); err != nil {
		t.Fatal(err)
	}
	cfg, err := h.OIDC.ConfigFrom(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	packageExec(t, db, store.UpsertSettingSQL(), oidcVerifiedLogin, cfg.LoginID, 0)

	// Re-encrypting the same plaintext replaces the verified envelope.
	plain := map[string]string{"oidc.password_login_disabled": "1"}
	if err := h.saveOIDCSettings(ctx, db, plain, map[string]string{"oidc.client_secret": encrypt()}); err == nil {
		t.Fatal("enabled SSO-only mode with an unverified envelope")
	}
	if readSetting(t, db, "oidc.client_secret").String != original ||
		readSetting(t, db, "oidc.password_login_disabled").String != "0" {
		t.Fatal("failed verification must roll back both settings")
	}
	if err := h.saveOIDCSettings(ctx, db, plain, nil); err != nil {
		t.Fatalf("retaining the verified envelope: %v", err)
	}
	if readSetting(t, db, "oidc.password_login_disabled").String != "1" {
		t.Fatal("SSO-only mode was not committed with the verified envelope")
	}
}
