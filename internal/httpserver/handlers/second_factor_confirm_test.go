package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestSecondFactorChangeNeedsConfirmation(t *testing.T) {
	rdb := portalTestRedis(t)
	h, db := registerTestHandlers(t, "second-factor-confirm.db")
	h.RDB = rdb
	h.Sessions = auth.NewSessionManager(rdb, "hpg_session", true, "lax", time.Minute)
	hash, err := auth.HashPassword("staff-password")
	if err != nil {
		t.Fatal(err)
	}
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, password_set, role)
		VALUES (7, 'owner@example.com', ?, 1, 'admin')`, hash)
	sess := &auth.Session{UserID: 7, Email: "owner@example.com", Role: "admin", CSRFToken: "tok"}

	for _, c := range []struct {
		body string
		want bool
	}{{"", false}, {"confirmation=wrong", false}, {"confirmation=staff-password", true}} {
		ran := false
		next := h.ConfirmSecondFactorChange(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran = true }))
		r := httptest.NewRequest(http.MethodPost, "/admin/2fa/disable", strings.NewReader(c.body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = r.WithContext(middleware.ContextWithSession(r.Context(), sess))
		w := httptest.NewRecorder()
		next.ServeHTTP(w, r)
		if ran != c.want {
			t.Errorf("body %q: ran=%v code=%d", c.body, ran, w.Code)
		}
	}
}

func TestSMSNumberLockedWhileSMSFactorIsOn(t *testing.T) {
	_, db := registerTestHandlers(t, "sms-number-lock.db")
	packageExec(t, db, `INSERT INTO users (id, email, password_hash, role, phone_e164, sms_otp_enabled)
		VALUES (7, 'owner@example.com', 'x', 'admin', '+48555111222', 1)`)
	ctx := t.Context()
	if !smsNumberLocked(ctx, db, 7, "+48555999999") || !smsNumberLocked(ctx, db, 7, "") {
		t.Error("number change must be refused")
	}
	if smsNumberLocked(ctx, db, 7, "+48555111222") {
		t.Error("unchanged number must pass")
	}
	packageExec(t, db, `UPDATE users SET sms_otp_enabled = 0 WHERE id = 7`)
	if smsNumberLocked(ctx, db, 7, "+48555999999") {
		t.Error("change without the SMS factor must pass")
	}
}
