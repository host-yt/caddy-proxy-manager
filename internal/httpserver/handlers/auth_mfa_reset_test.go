package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func mfaResetTestUser(t *testing.T) (*sql.DB, int64, string) {
	t.Helper()
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "mfa.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	id, email, cleanup := insertEpochTestUser(t, db, "admin")
	t.Cleanup(cleanup)
	return db, id, email
}

func TestUsersReset2FAInvalidatesPendingProof(t *testing.T) {
	db, id, email := mfaResetTestUser(t)
	h := epochTestHandlers(db)
	ctx := context.Background()
	if _, err := db.Exec(`UPDATE users SET totp_secret = 'old', totp_secret_enc = 'old-enc',
		totp_enabled = 1, sms_otp_enabled = 1, email_otp_enabled = 1 WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	epoch, err := auth.UserEpoch(ctx, db, id)
	if err != nil {
		t.Fatal(err)
	}
	pend := pending2FA{UserID: id, Email: email, Epoch: epoch}

	admin := &AdminHandlers{DB: h.DB, Logger: h.Logger}
	router := chi.NewRouter()
	router.Post("/admin/users/{id}/reset-2fa", admin.UsersReset2FA)
	req := httptest.NewRequest(http.MethodPost, "/admin/users/"+itoa64(id)+"/reset-2fa", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req.WithContext(middleware.ContextWithSession(req.Context(),
		&auth.Session{UserID: id + 1, Role: "super_admin"})))
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/admin/users?flash=") {
		t.Fatalf("reset: status %d, location %q", rec.Code, rec.Header().Get("Location"))
	}

	var enabled bool
	if err := db.QueryRow(`SELECT totp_enabled OR sms_otp_enabled OR email_otp_enabled
		OR totp_secret IS NOT NULL OR totp_secret_enc IS NOT NULL FROM users WHERE id = ?`, id).Scan(&enabled); err != nil || enabled {
		t.Fatalf("reset left enrollment data: present=%v, err=%v", enabled, err)
	}

	// Replacement enrollment must not make a pre-reset proof current again.
	if _, err := db.Exec("UPDATE users SET totp_secret = 'replacement', totp_enabled = 1 WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRequest(http.MethodPost, "/auth/2fa", nil)
	if _, ok := h.claimsForPending(ctx, httptest.NewRecorder(), login, pend); ok {
		t.Fatal("pre-reset proof accepted after replacement enrollment")
	}
	pend.Epoch, err = auth.UserEpoch(ctx, db, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := h.claimsForPending(ctx, httptest.NewRecorder(), login, pend); !ok {
		t.Fatal("current proof rejected after replacement enrollment")
	}
}

func TestLegacyOTPVerifyRequiresEnrolledFactor(t *testing.T) {
	rdb := portalTestRedis(t)
	db, id, email := mfaResetTestUser(t)
	h := epochTestHandlers(db)
	h.RDB = rdb
	if _, err := db.Exec("UPDATE users SET totp_enabled = 1 WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		method string
		verify http.HandlerFunc
	}{
		{"email", h.EmailOTPVerify},
		{"sms", h.SMSOTPVerify},
	} {
		t.Run(tc.method, func(t *testing.T) {
			ctx := context.Background()
			pending, err := h.issuePending2FA(ctx, id, email, "admin", 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rdb.Del(ctx, pending2FAKeyPrefix+pending).Err() })
			req := httptest.NewRequest(http.MethodPost, "/auth/"+tc.method+"-otp", nil)
			req.AddCookie(&http.Cookie{Name: "hpg_2fa_pending", Value: pending})
			req.AddCookie(&http.Cookie{Name: "hpg_" + tc.method + "otp", Value: "unused"})
			rec := httptest.NewRecorder()
			tc.verify(rec, req)
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/auth/2fa" {
				t.Fatalf("unenrolled factor: status %d, location %q, want redirect to picker",
					rec.Code, rec.Header().Get("Location"))
			}
		})
	}
}
