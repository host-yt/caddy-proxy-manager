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
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
	"github.com/host-yt/caddy-proxy-manager/internal/webhook"
)

func TestWebhooksCreateRequiresCheckedEnabled(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "webhooks.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	state, err := installstate.New(t.TempDir(), strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	dbFunc := func() *sql.DB { return db }
	logger := slog.Default()
	svc := webhook.New(dbFunc, state, logger)
	h := &AdminHandlers{DB: dbFunc, Logger: logger, Webhooks: svc}

	save := func(target, endpointURL, enabled string, wantEnabled, wantQueued int) {
		t.Helper()
		form := url.Values{"name": {"ops"}, "url": {endpointURL}, "secret": {"test-signing-secret"}}
		if enabled != "" {
			form.Set("enabled", enabled)
		}
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.WebhooksCreate(rec, req)
		if loc := rec.Header().Get("Location"); !strings.Contains(loc, "flash=saved") {
			t.Fatalf("save redirect = %q, want success", loc)
		}
		var gotURL string
		var gotEnabled int
		if err := db.QueryRow(`SELECT url, is_enabled FROM webhook_endpoints WHERE name = 'ops'`).Scan(&gotURL, &gotEnabled); err != nil {
			t.Fatal(err)
		}
		if gotURL != endpointURL || gotEnabled != wantEnabled {
			t.Fatalf("saved endpoint = (%q, %d), want (%q, %d)", gotURL, gotEnabled, endpointURL, wantEnabled)
		}

		svc.Emit(t.Context(), webhook.EventRouteActive, nil)
		var queued int
		if err := db.QueryRow(`SELECT COUNT(*) FROM webhook_deliveries`).Scan(&queued); err != nil {
			t.Fatal(err)
		}
		if queued != wantQueued {
			t.Fatalf("queued deliveries = %d, want %d", queued, wantQueued)
		}
	}

	save("/admin/webhooks", "https://ops.invalid/hook", "", 0, 0)
	save("/admin/webhooks", "https://ops.invalid/hook", "1", 1, 1)
	save("/admin/webhooks", "https://replacement.invalid/hook", "", 0, 1)
	save("/admin/webhooks", "https://replacement.invalid/hook", "unexpected", 0, 1)
	save("/admin/webhooks?enabled=1", "https://replacement.invalid/hook", "", 0, 1)

	svc.Dispatch(t.Context())
	var status, reason string
	if err := db.QueryRow(`SELECT status, last_error FROM webhook_deliveries`).Scan(&status, &reason); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || reason != "endpoint missing or disabled" {
		t.Fatalf("previously queued delivery = (%q, %q), want dispatch refused for disabled endpoint", status, reason)
	}
}
