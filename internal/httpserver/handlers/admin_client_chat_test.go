package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func TestClientChatDailyLimitForm(t *testing.T) {
	h := limitedAdminHandlers(mtlsTLSEditDB(t))
	for _, tc := range []struct {
		form    string
		want    int
		invalid bool
	}{
		{"client_daily_limit=7", 7, false},
		{"default_provider=openai", 7, false},
		{"client_daily_limit=-1", 7, true},
		{"client_daily_limit=1&client_daily_limit=0", 7, true},
		{"client_daily_limit=", 0, false},
		{"client_daily_limit=5", 5, false},
		{"client_daily_limit=0", 0, false},
	} {
		r := httptest.NewRequest("POST", "/admin/settings/ai", strings.NewReader(tc.form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = r.WithContext(middleware.ContextWithSession(r.Context(), &auth.Session{Role: "super_admin", UserID: 1}))
		w := httptest.NewRecorder()
		h.SettingsAI(w, r)
		if w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "err=") != tc.invalid {
			t.Fatalf("%s: %d %s", tc.form, w.Code, w.Header().Get("Location"))
		}
		if got := h.loadAIView(t.Context()).ClientDailyLimit; got != tc.want {
			t.Fatalf("%s: limit %d, want %d", tc.form, got, tc.want)
		}
	}
}

func TestClientChatEditScope(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, q := range []string{
		`INSERT INTO resellers (id, name, slug) VALUES (7, 'Partner', 'partner')`,
		`INSERT INTO users (id, email, password_hash, role, reseller_id) VALUES
		 (2, 'partner@example.test', 'x', 'reseller', 7),
		 (3, 'admin@example.test', 'x', 'admin', NULL),
		 (4, 'customer@example.test', 'x', 'client', NULL)`,
		`INSERT INTO clients (id, user_id, display_name, reseller_id) VALUES (9, 4, 'customer', 7)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	h := limitedAdminHandlers(db)
	tpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatal(err)
	}
	h.Templates = tpls
	api := &APIHandlers{DB: h.DB, Logger: h.Logger, AdminScope: h.AdminScope}
	router := chi.NewRouter()
	router.Get("/admin/clients", h.ClientsList)
	router.Post("/admin/clients/{id}/edit", h.ClientsUpdate)
	router.Get("/api/v1/clients", api.ClientsList)
	router.Get("/api/v1/clients/{id}", api.ClientGet)
	router.Patch("/api/v1/clients/{id}", api.ClientUpdate)
	reseller := &auth.Session{UserID: 2, Role: "reseller", ResellerID: 7}
	call := func(sess *auth.Session, method, path, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if strings.HasPrefix(path, "/admin/") {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r = r.WithContext(middleware.ContextWithSession(r.Context(), sess))
		} else {
			caller := &middleware.APICaller{UserID: sess.UserID, Role: sess.Role}
			r = r.WithContext(middleware.ContextWithAPICaller(r.Context(), caller))
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Header().Get("Location"), "err=") {
			t.Fatalf("%s %s: %d %s %s", method, path, w.Code, w.Header().Get("Location"), w.Body.String())
		}
		return w.Body.String()
	}
	const form = "display_name=customer&email=customer@example.test"
	const off = `{"ai_chat_enabled":false}`
	const on = `{"ai_chat_enabled":true}`
	call(reseller, "POST", "/admin/clients/1/edit", form+"&ai_chat_enabled=0", http.StatusForbidden)
	call(reseller, "PATCH", "/api/v1/clients/1", off, http.StatusForbidden)
	call(&auth.Session{Role: "client", UserID: 4}, "PATCH", "/api/v1/clients/9", off, http.StatusForbidden)
	if !strings.Contains(call(platformSess, "GET", "/api/v1/clients/1", "", 200), `"ai_chat_enabled":true`) {
		t.Fatal("foreign client changed or default disabled")
	}
	call(reseller, "POST", "/admin/clients/9/edit", form+"&ai_chat_enabled=0", http.StatusSeeOther)
	call(reseller, "POST", "/admin/clients/9/edit", form+"&ai_chat_enabled=1&ai_chat_enabled=0", http.StatusBadRequest)
	call(reseller, "PATCH", "/api/v1/clients/9", `{"ai_chat_enabled":"true"}`, http.StatusBadRequest)
	call(reseller, "POST", "/admin/clients/9/edit", form, http.StatusSeeOther)
	call(reseller, "PATCH", "/api/v1/clients/9", `{"external_ref":"updated"}`, 200)
	if !strings.Contains(call(reseller, "GET", "/api/v1/clients", "", 200), `"ai_chat_enabled":false`) {
		t.Fatal("missing or overwritten chat flag")
	}
	html := call(reseller, "GET", "/admin/clients?lang=pl", "", 200)
	if !strings.Contains(html, `data-ai-chat="0"`) || !strings.Contains(html, "Dostęp do czatu AI") {
		t.Fatal("edit form missing tenant value or Polish label")
	}
	call(reseller, "PATCH", "/api/v1/clients/9", on, 200)
	if !strings.Contains(call(reseller, "GET", "/api/v1/clients/9", "", 200), `"ai_chat_enabled":true`) {
		t.Fatal("reseller could not re-enable own client")
	}
	call(platformSess, "PATCH", "/api/v1/clients/9", off, 200)
	if !strings.Contains(call(platformSess, "GET", "/api/v1/clients/9", "", 200), `"ai_chat_enabled":false`) {
		t.Fatal("admin could not disable chat")
	}
	call(platformSess, "POST", "/admin/clients/9/edit", form+"&ai_chat_enabled=1", http.StatusSeeOther)
	if err := h.checkClientChat(t.Context(), 4); err != nil {
		t.Fatalf("admin could not re-enable chat: %v", err)
	}
}
