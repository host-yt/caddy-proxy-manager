package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

// A billing system repeats an order when the response was lost.
func TestFOSSBillingProvisionClientRetry(t *testing.T) {
	admin, _ := packageHandlers(t)
	h := &FOSSBillingHandlers{DB: admin.DB, AdminScope: admin.AdminScope}
	provision := func(ref string, want int) string {
		t.Helper()
		body := `{"email":"retry@example.com","name":"Retry","external_ref":"` + ref + `"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/provisioning/client", strings.NewReader(body))
		rec := httptest.NewRecorder()
		h.ProvisionClient(rec, req.WithContext(middleware.ContextWithAPICaller(req.Context(),
			&middleware.APICaller{UserID: 1, Role: "super_admin"})))
		if rec.Code != want {
			t.Fatalf("ref %q: got %d, want %d, body %s", ref, rec.Code, want, rec.Body.String())
		}
		return rec.Body.String()
	}
	first := provision("ord-1", http.StatusCreated)
	if retry := provision("ord-1", http.StatusOK); retry != first {
		t.Fatalf("retry body %s, want %s", retry, first)
	}
	provision("ORD-1", http.StatusConflict)
	provision("", http.StatusConflict)
}
