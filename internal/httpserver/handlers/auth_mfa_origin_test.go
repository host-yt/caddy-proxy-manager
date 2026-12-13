package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPanelMFAPostRequiresSameOrigin(t *testing.T) {
	h := &AuthHandlers{}
	routes := []struct {
		path string
		post http.HandlerFunc
		pass int
	}{
		{"/auth/2fa", h.TOTPVerify, http.StatusSeeOther},
		{"/auth/2fa/send", h.TwoFASend, http.StatusUnauthorized},
		{"/auth/sms-otp", h.SMSOTPVerify, http.StatusSeeOther},
		{"/auth/email-otp", h.EmailOTPVerify, http.StatusSeeOther},
	}
	for _, route := range routes {
		for _, tc := range []struct {
			name, target, proto string
			origin              []string
			sameOrigin          bool
		}{
			{"TLS", "https://panel.example.test:443", "", []string{"https://panel.example.test"}, true},
			{"proxy", "http://panel.example.test", "https", []string{"https://panel.example.test"}, true},
			{"local HTTP", "http://localhost:8080", "", []string{"http://localhost:8080"}, true},
			{"sibling", "https://panel.example.test", "", []string{"https://other.example.test"}, false},
			{"wrong scheme", "https://panel.example.test", "", []string{"http://panel.example.test"}, false},
			{"wrong port", "https://panel.example.test:8443", "", []string{"https://panel.example.test"}, false},
			{"missing", "https://panel.example.test", "", nil, false},
			{"null", "https://panel.example.test", "", []string{"null"}, false},
			{"duplicate", "https://panel.example.test", "", []string{"https://panel.example.test", "https://other.example.test"}, false},
		} {
			t.Run(route.path+"/"+tc.name, func(t *testing.T) {
				r := httptest.NewRequest(http.MethodPost, tc.target+route.path, nil)
				r.Header.Set("X-Forwarded-Proto", tc.proto)
				r.Header.Set("X-Forwarded-Host", "other.example.test")
				for _, origin := range tc.origin {
					r.Header.Add("Origin", origin)
				}
				want := route.pass // same-origin request reaches the missing-ticket check
				if !tc.sameOrigin {
					// Origin rejection must happen before the handler uses any ticket.
					for _, name := range []string{"hpg_2fa_pending", "hpg_smsotp", "hpg_emailotp"} {
						r.AddCookie(&http.Cookie{Name: name, Value: "opaque-ticket"})
					}
					want = http.StatusForbidden
				}
				w := httptest.NewRecorder()
				route.post(w, r)
				if w.Code != want || len(w.Result().Cookies()) != 0 {
					t.Fatalf("got status %d with %d cookies, want status %d and no cookies", w.Code, len(w.Result().Cookies()), want)
				}
			})
		}
	}
}
