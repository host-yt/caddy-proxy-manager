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
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestPasskeyLoginFinishBodyLimit(t *testing.T) {
	rdb := portalTestRedis(t)
	wa, err := auth.NewWebAuthn("https://panel.example", "Panel")
	if err != nil {
		t.Fatal(err)
	}
	h := &PasskeyHandlers{
		WA: wa, RDB: rdb, Sessions: &auth.Manager{},
		DB: func() *sql.DB { return &sql.DB{} }, // These requests stop before credential lookup.
	}
	finish := middleware.VerifyCSRF(http.HandlerFunc(h.LoginFinish))
	for _, tc := range []struct {
		name    string
		size    int
		chunked bool
		want    int
	}{
		{"at limit, invalid assertion", 65536, false, http.StatusBadRequest},
		{"over limit, known length", 65537, false, http.StatusRequestEntityTooLarge},
		{"over limit, unknown length", 65537, true, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			begin := httptest.NewRecorder()
			h.LoginBegin(begin, httptest.NewRequest(http.MethodPost, "/auth/passkey/login/begin", nil))
			ticket := cookieNamed(begin, "hpg_wa_login")
			if begin.Code != http.StatusOK || ticket == nil {
				t.Fatalf("begin: %d, missing ticket: %t", begin.Code, ticket == nil)
			}

			body := strings.NewReader("{}" + strings.Repeat(" ", tc.size-2))
			req := httptest.NewRequest(http.MethodPost, "/auth/passkey/login/finish", body)
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(ticket)
			if tc.chunked {
				req.ContentLength = -1
				req.TransferEncoding = []string{"chunked"}
			}
			rec := httptest.NewRecorder()
			finish.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("finish: got %d (%s), want %d", rec.Code, rec.Body, tc.want)
			}
		})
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
