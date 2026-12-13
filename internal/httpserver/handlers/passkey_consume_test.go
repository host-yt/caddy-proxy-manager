package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

// LoginFinish is anonymous (no CSRF-middleware body cap), so it must bound
// the body itself.
func TestPasskeyLoginFinishBodyLimit(t *testing.T) {
	wa, err := auth.NewWebAuthn("https://panel.example", "Panel")
	if err != nil {
		t.Fatal(err)
	}
	h := &PasskeyHandlers{
		WA: wa, RDB: portalTestRedis(t), Sessions: &auth.Manager{},
		DB: func() *sql.DB { return &sql.DB{} }, // requests stop before credential lookup
	}
	for _, tc := range []struct {
		size    int
		chunked bool
		want    int
	}{
		{maxPasskeyAssertionBytes, false, http.StatusBadRequest},
		{maxPasskeyAssertionBytes + 1, false, http.StatusRequestEntityTooLarge},
		{maxPasskeyAssertionBytes + 1, true, http.StatusRequestEntityTooLarge},
	} {
		begin := httptest.NewRecorder()
		h.LoginBegin(begin, httptest.NewRequest(http.MethodPost, "/auth/passkey/login/begin", nil))
		ticket := cookieNamed(begin, "hpg_wa_login")
		if ticket == nil {
			t.Fatalf("begin: %d, no ticket", begin.Code)
		}
		req := httptest.NewRequest(http.MethodPost, "/auth/passkey/login/finish",
			strings.NewReader("{}"+strings.Repeat(" ", tc.size-2)))
		req.AddCookie(ticket)
		if tc.chunked {
			req.ContentLength = -1
		}
		rec := httptest.NewRecorder()
		h.LoginFinish(rec, req)
		if rec.Code != tc.want {
			t.Errorf("size %d chunked %v: got %d, want %d", tc.size, tc.chunked, rec.Code, tc.want)
		}
	}
}

func TestPasskeyConsumeSingleUse(t *testing.T) {
	rdb := portalTestRedis(t)
	h := &PasskeyHandlers{RDB: rdb}
	ctx := context.Background()
	ticket, err := h.stash(ctx, "wa:test:", &webauthn.SessionData{Challenge: "c"})
	if err != nil {
		t.Fatal(err)
	}
	var sd webauthn.SessionData
	if err := h.consume(ctx, "wa:test:"+ticket, &sd); err != nil || sd.Challenge != "c" {
		t.Fatalf("first consume: %v %q", err, sd.Challenge)
	}
	if err := h.consume(ctx, "wa:test:"+ticket, &sd); err == nil {
		t.Fatal("second consume must fail")
	}
}
