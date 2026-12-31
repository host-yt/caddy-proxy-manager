package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

func TestAPIRouteBalance(t *testing.T) {
	db := mtlsTLSEditDB(t)
	logger := discardLoggerWP3()
	h := &APIHandlers{
		DB: func() *sql.DB { return db }, Logger: logger,
		Routes: &routes.Service{
			DB: db, Logger: logger, BgCtx: cancelledCtxWP3(),
			EncryptSecret: func(string) (string, error) { return "sealed", nil },
		},
	}
	router := chi.NewRouter()
	router.Post("/api/v1/routes", h.RouteCreate)
	router.Get("/api/v1/routes/{id}", h.RouteGet)
	router.Patch("/api/v1/routes/{id}", h.RouteUpdate)
	request := func(method, path, role, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		ctx := middleware.ContextWithAPICaller(req.Context(), &middleware.APICaller{UserID: 1, Role: role})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req.WithContext(ctx))
		if rec.Code != status {
			t.Fatalf("%s %s: got %d, want %d (%s)", method, path, rec.Code, status, rec.Body.String())
		}
		return rec
	}

	const collection = "/api/v1/routes"
	const create = `{"service_id":1,"domain":"balance.example","upstream_port":10002,"ssl":false,`
	request(http.MethodPost, collection, "super_admin", create+`"lb_policy":"header"}`, http.StatusBadRequest)
	const settings = `"lb_policy":"weighted_round_robin","lb_cookie_secret":"example-value","health_uri":" ready ","health_interval":900,"health_passive":true`
	request(http.MethodPost, collection, "client", create+settings+"}", http.StatusForbidden)
	created := request(http.MethodPost, collection, "super_admin", create+settings+"}", http.StatusCreated)
	var result struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &result); err != nil || result.ID == 0 {
		t.Fatalf("create response: %s (%v)", created.Body.String(), err)
	}
	detail := fmt.Sprintf("%s/%d", collection, result.ID)
	var stored string
	if err := db.QueryRow("SELECT lb_cookie_secret FROM routes WHERE id = ?", result.ID).Scan(&stored); err != nil || stored != "sealed" {
		t.Fatalf("cookie secret was not sealed: %v", err)
	}

	read := func() routes.BalanceSettings {
		t.Helper()
		response := request(http.MethodGet, detail, "client", "", http.StatusOK)
		var got routes.BalanceSettings
		if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(response.Body.String(), "lb_cookie_secret") {
			t.Fatal("GET exposed the write-only field")
		}
		return got
	}
	got := read()
	if got.LBPolicy != "round_robin" || got.HealthURI != "/ready" ||
		got.HealthInterval != 300 || got.HealthTimeout != 5 || !got.HealthPassive {
		t.Fatalf("create settings = %+v", got)
	}
	request(http.MethodPatch, detail, "super_admin", `{"health_uri":"/%zz","health_passive":false}`, http.StatusBadRequest)
	if after := read(); after != got {
		t.Fatalf("invalid patch changed settings: %+v", after)
	}
	request(http.MethodPatch, detail, "super_admin", `{"lb_policy":"query","lb_header_field":" region ","health_uri":"","health_passive":false,"lb_try_interval_ms":0,"lb_cookie_secret":""}`, http.StatusOK)
	got = read()
	if got.LBPolicy != "query" || got.LBHeaderField != "region" || got.HealthURI != "" || got.HealthPassive ||
		got.HealthInterval != 300 || got.LBTryInterval != 0 {
		t.Fatalf("patch settings = %+v", got)
	}
	if err := db.QueryRow("SELECT lb_cookie_secret FROM routes WHERE id = ?", result.ID).Scan(&stored); err != nil || stored != "" {
		t.Fatalf("cookie secret was not cleared: %v", err)
	}
}
