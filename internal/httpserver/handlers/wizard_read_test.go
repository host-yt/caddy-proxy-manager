package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
)

func TestWizardProtectsSetupReads(t *testing.T) {
	wiz := newTestWizard(t)
	const token = "setup-test-token"
	const caddyURL = "http://caddy-private.example:2019"
	t.Setenv("CADDY_ADMIN_URL", caddyURL)
	s := installstate.State{
		CurrentStep: installstate.StepAdmin,
		Admin:       &installstate.AdminState{Email: "operator@example.test"},
		DB:          &installstate.DBState{Host: "db-private.example"},
		App:         &installstate.AppState{URL: "https://panel.example.test"},
		SMTP:        &installstate.SMTPState{Host: "smtp-private.example"},
	}
	if err := wiz.State.Save(&s); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, query, expectedToken, headerToken, secret string
		loopback, forwarded, authorized                 bool
	}{
		{name: "saved step", expectedToken: token, secret: s.Admin.Email},
		{name: "admin", query: "?step=admin", expectedToken: token, secret: s.Admin.Email},
		{name: "db", query: "?step=db", expectedToken: token, secret: s.DB.Host},
		{name: "app", query: "?step=app", expectedToken: token, secret: s.App.URL},
		{name: "smtp", query: "?step=smtp", expectedToken: token, secret: s.SMTP.Host},
		{name: "caddy", query: "?step=caddy", expectedToken: token, secret: caddyURL},
		{name: "done before completion", query: "?step=done", expectedToken: token, secret: s.App.URL},
		{name: "query token ignored", query: "?step=admin&install_token=" + token, expectedToken: token, secret: s.Admin.Email},
		{name: "wrong header", expectedToken: token, headerToken: "incorrect", secret: s.Admin.Email},
		{name: "remote without configured token", secret: s.Admin.Email},
		{name: "proxied loopback", secret: s.Admin.Email, loopback: true, forwarded: true},
		{name: "loopback still needs configured token", expectedToken: token, secret: s.Admin.Email, loopback: true},
		{name: "direct loopback without configured token", secret: s.Admin.Email, loopback: true, authorized: true},
		{name: "valid header", expectedToken: token, headerToken: token, secret: s.Admin.Email, authorized: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://panel.example.test/install"+tc.query, nil)
			req.Header.Set("X-Install-Token", tc.headerToken)
			if tc.loopback {
				req.RemoteAddr = "127.0.0.1:12345"
			}
			if tc.forwarded {
				req.Header.Set("X-Forwarded-For", "203.0.113.1")
			}
			rr := httptest.NewRecorder()
			wiz.Index(rr, req, tc.expectedToken)
			body := rr.Body.String()
			if rr.Code != http.StatusOK || strings.Contains(body, tc.secret) != tc.authorized ||
				strings.Contains(body, "/install/start") == tc.authorized {
				t.Fatalf("unexpected setup view: status %d, authorized %t", rr.Code, tc.authorized)
			}
			if rr.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("installer response must not be cached")
			}
		})
	}

	t.Run("welcome token resumes through cookie", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://panel.example.test/install/start",
			strings.NewReader("install_token="+token))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		middleware.InstallGuard(wiz.State.IsInstalled, token)(http.HandlerFunc(wiz.Start)).ServeHTTP(rr, req)
		res := rr.Result()
		cookies := res.Cookies()
		if rr.Code != http.StatusSeeOther || res.Header.Get("Location") != "/install?step=admin" || len(cookies) != 1 {
			t.Fatalf("expected redirect to saved step and a token cookie, got status %d", rr.Code)
		}
		req = httptest.NewRequest(http.MethodGet, res.Header.Get("Location"), nil)
		req.AddCookie(cookies[0])
		rr = httptest.NewRecorder()
		wiz.Index(rr, req, token)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), s.Admin.Email) {
			t.Fatal("authorized browser could not resume setup")
		}
	})

	t.Run("completed install stays locked", func(t *testing.T) {
		s.Installed = true
		s.CurrentStep = installstate.StepDone
		if err := wiz.State.Save(&s); err != nil {
			t.Fatal(err)
		}
		rr := httptest.NewRecorder()
		wiz.Index(rr, httptest.NewRequest(http.MethodGet, "/install?step=admin", nil), token)
		if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/auth/login" {
			t.Fatal("completed installer did not redirect to login")
		}
		rr = httptest.NewRecorder()
		wiz.Index(rr, httptest.NewRequest(http.MethodGet, "/install?step=done", nil), token)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Install complete") {
			t.Fatal("completion screen did not render after the token was cleared")
		}
	})
}
