package handlers

import (
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/webhook"
)

// TestWebhooksCreateEnabledNeedsCheckbox: an unchecked checkbox submits no
// value, which must save a disabled endpoint, not an enabled one.
func TestWebhooksCreateEnabledNeedsCheckbox(t *testing.T) {
	db := mtlsTLSEditDB(t)
	state, err := installstate.New(t.TempDir(), strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	dbf := func() *sql.DB { return db }
	h := &AdminHandlers{DB: dbf, Logger: slog.Default(), Webhooks: webhook.New(dbf, state, slog.Default())}
	for name, want := range map[string]int{"off": 0, "on": 1} {
		form := url.Values{"name": {name}, "url": {"https://1.1.1.1/hook"}, "secret": {"s3cret"}}
		if want == 1 {
			form.Set("enabled", "1")
		}
		req := httptest.NewRequest(http.MethodPost, "/admin/webhooks", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.WebhooksCreate(httptest.NewRecorder(), req)
		var got int
		if err := db.QueryRow(`SELECT is_enabled FROM webhook_endpoints WHERE name = ?`, name).Scan(&got); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != want {
			t.Errorf("%s: is_enabled = %d, want %d", name, got, want)
		}
	}
}
