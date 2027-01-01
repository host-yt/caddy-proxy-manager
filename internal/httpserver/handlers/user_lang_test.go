package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
)

func TestImpersonationKeepsCustomerLanguage(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, lang TEXT NOT NULL DEFAULT '');
		INSERT INTO users (id, email, lang) VALUES (1, 'a@example.com', 'pl')`); err != nil {
		t.Fatal(err)
	}
	h := &ClientHandlers{DB: func() *sql.DB { return db }}
	for _, c := range []struct {
		impersonator int64
		want         string
	}{{9, "pl"}, {0, "en"}} {
		r := httptest.NewRequest(http.MethodGet, "/app?flash=Token+revoked", nil)
		r.AddCookie(&http.Cookie{Name: "hpg_lang", Value: "en"})
		r = r.WithContext(middleware.ContextWithSession(r.Context(), &auth.Session{UserID: 1, Role: "client", ImpersonatorUserID: c.impersonator}))
		h.base(r, "x")
		if got := i18n.Recipient(context.Background(), db, "a@example.com", ""); got != c.want {
			t.Errorf("impersonator %d: stored %q, want %q", c.impersonator, got, c.want)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/app?flash=Token+revoked", nil)
	r.AddCookie(&http.Cookie{Name: "hpg_lang", Value: "pl"})
	if got := h.base(r, "x").Flash; got != "Token unieważniono" {
		t.Errorf("flash = %q", got)
	}
}
