package routes

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// An mTLS (or PQ-only) route's client-auth policy lives in
// srv0.tls_connection_policies, outside the per-route @id surface. Activating
// it incrementally would serve the route before the policy exists, so it must
// go out as a full /load.
func TestPushRouteIncremental_TLSPolicyRoutesUseFullLoad(t *testing.T) {
	for _, col := range []string{"require_client_cert", "tls_pq_only"} {
		t.Run(col, func(t *testing.T) {
			db := newPushTestDB(t)
			var (
				mu    sync.Mutex
				calls []string
			)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				calls = append(calls, r.Method+" "+r.URL.Path)
				mu.Unlock()
				if r.Method == http.MethodGet {
					_, _ = io.WriteString(w, "[]") // empty route array: no clash, not present
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			nodeID := seedNodeAndRoute(t, db, srv.URL, "secure.example")
			if _, err := db.Exec("UPDATE routes SET " + col + " = 1 WHERE domain = 'secure.example'"); err != nil {
				t.Fatal(err)
			}
			var routeID int64
			if err := db.QueryRow("SELECT id FROM routes WHERE domain = 'secure.example'").Scan(&routeID); err != nil {
				t.Fatal(err)
			}
			svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), IncrementalPush: true}
			if err := svc.pushRouteIncremental(context.Background(), nodeID, routeID, routeUpsert); err != nil {
				t.Fatalf("push: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			loaded := false
			for _, c := range calls {
				if c == "POST /load" {
					loaded = true
				}
			}
			if !loaded {
				t.Errorf("no full /load; node saw only %v", calls)
			}
		})
	}
}
