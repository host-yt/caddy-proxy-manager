package routes

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
)

func TestPlanRateLimitFullAndIncrementalBuilds(t *testing.T) {
	db := migratedSQLite(t)
	id := seedWP1(t, db, "", "")
	svc := &Service{DB: db, Logger: slog.Default(), RateLimitModuleAvailable: true}
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		rpm       any
		module    int
		want      string
		wantProxy bool
	}{
		{"null cap on stock node", nil, 0, `"handler":"reverse_proxy"`, true},
		{"plan cap with route toggle off", 25, 1, `"max_events":25`, true},
		{"probe overrides global module flag", 25, 0, `"status_code":503`, false},
		{"plan cap changed", 40, 1, `"max_events":40`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := db.Exec("UPDATE plans SET rate_limit_rpm=? WHERE id=1", tc.rpm); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec("UPDATE caddy_nodes SET modules_probed_at=CURRENT_TIMESTAMP, has_rate_limit=? WHERE id=1", tc.module); err != nil {
				t.Fatal(err)
			}
			full, err := svc.buildNodePush(ctx, 1)
			if err != nil {
				t.Fatal(err)
			}
			server := nodeSnapshotManifest(full.cfg)["apps/http/servers/srv0"].(map[string]any)
			fullRoutes := server["routes"].([]any)
			if len(fullRoutes) != 1 {
				t.Fatalf("want one compiled customer route, got %d", len(fullRoutes))
			}
			route, ok, err := svc.buildOneRoute(ctx, 1, id)
			if err != nil || !ok {
				t.Fatalf("buildOneRoute: found=%v err=%v", ok, err)
			}
			fullJSON, _ := json.Marshal(fullRoutes[0])
			incrementalJSON, _ := json.Marshal(caddyapi.BuildRoute(route))
			if string(fullJSON) != string(incrementalJSON) {
				t.Fatalf("full and incremental routes differ:\n%s\n%s", fullJSON, incrementalJSON)
			}
			s := string(fullJSON)
			if !strings.Contains(s, tc.want) || strings.Contains(s, `"handler":"reverse_proxy"`) != tc.wantProxy ||
				strings.Contains(s, `"handler":"rate_limit"`) != (tc.rpm != nil && tc.module == 1) {
				t.Fatalf("unexpected routing policy: %s", s)
			}
		})
	}
}
