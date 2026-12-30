package routes

import (
	"context"
	"errors"
	"log/slog"
	"testing"
)

func TestPlanRateLimit(t *testing.T) {
	for _, c := range []struct {
		name       string
		enabled    bool
		window     string
		max, rpm   int
		wantOn     bool
		wantWindow string
		wantMax    int
	}{
		{"no plan cap keeps route", true, "1s", 50, 0, true, "1s", 50},
		{"no plan cap, no limiter", false, "", 0, 0, false, "", 0},
		{"route without limiter gets plan", false, "1m", 100, 60, true, "1m", 60},
		{"within cap kept", true, "10s", 10, 60, true, "10s", 10},
		{"exactly cap kept", true, "1h", 3600, 60, true, "1h", 3600},
		{"over cap clamped", true, "1s", 2, 60, true, "1m", 60},
		{"stored zero means 100/1m", true, "", 0, 60, true, "1m", 60},
	} {
		on, w, m := PlanRateLimit(c.enabled, c.window, c.max, c.rpm)
		if on != c.wantOn || w != c.wantWindow || m != c.wantMax {
			t.Errorf("%s: got %v %q %d, want %v %q %d", c.name, on, w, m, c.wantOn, c.wantWindow, c.wantMax)
		}
	}
}

// The plan cap is enforced on save (API path) and clamped at build time.
func TestPlanRateCapSaveAndBuild(t *testing.T) {
	db := migratedSQLite(t)
	id := seedWP1(t, db, "", "")
	if _, err := db.Exec(`UPDATE plans SET rate_limit_rpm = 60 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	// Queue the port edit's push so it can't race the manual builds on SQLite.
	svc := &Service{DB: db, Logger: slog.Default(), PushDebounceMs: 3_600_000, RateLimitModuleAvailable: true,
		PanelInternalHost: "panel", PanelInternalPort: 8080}
	ctx := context.Background()

	on, win, maxEv := true, "1s", 5
	if _, err := svc.UpdateRoute(ctx, 0, id, UpdateInput{RateEnabled: &on, RateWindow: &win, RateMaxEvents: &maxEv}); !errors.Is(err, ErrInvalidRouteField) {
		t.Fatalf("over-cap limiter saved: err=%v", err)
	}

	// A row written before the cap existed is clamped, not emitted as stored.
	if _, err := db.Exec(`UPDATE routes SET rate_enabled = 1, rate_window = '1s', rate_max_events = 5 WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	// An edit that leaves the limiter alone is not blocked by the old row.
	port := 8081
	if _, err := svc.UpdateRoute(ctx, 0, id, UpdateInput{UpstreamPort: &port}); err != nil {
		t.Fatalf("port-only update of an over-cap route: %v", err)
	}
	svc.debounceMu.Lock()
	timer := svc.debouncers[1]
	svc.debounceMu.Unlock()
	if timer == nil || !timer.Stop() {
		t.Fatal("expected a pending push for node 1 after the port-only update")
	}
	built, _, err := svc.buildRoutesForNode(ctx, 1)
	if err != nil || len(built) != 1 {
		t.Fatalf("build: %v (%d routes)", err, len(built))
	}
	if r := built[0]; !r.RateLimitEnabled || r.RateLimitWindow != "1m" || r.RateLimitMaxEvents != 60 {
		t.Fatalf("not clamped: %v %q %d", r.RateLimitEnabled, r.RateLimitWindow, r.RateLimitMaxEvents)
	}
	for _, tc := range []struct {
		rpm       int
		key, want string
	}{
		{60, "{http.request.uuid}", ""},
		{60, "{http.request.uri}", ""},
		{60, "{http.request.header.X-API-Key}", ""},
		{60, "static", "static"},
		{60, "{http.request.remote.host}", "{http.request.remote.host}"},
		{0, "{http.request.uri}", "{http.request.uri}"},
	} {
		if _, err := db.Exec("UPDATE plans SET rate_limit_rpm = ? WHERE id = 1", tc.rpm); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("UPDATE routes SET rate_window = '1m', rate_max_events = 60, rate_key = ? WHERE id = ?", tc.key, id); err != nil {
			t.Fatal(err)
		}
		built, _, err := svc.buildRoutesForNode(ctx, 1)
		if err != nil || len(built) != 1 {
			t.Fatalf("build: %v (%d routes)", err, len(built))
		}
		if got := built[0].RateLimitKey; got != tc.want {
			t.Errorf("cap %d, key %q: got %q, want %q", tc.rpm, tc.key, got, tc.want)
		}
	}
}

func TestUpdateRejectsNonpositiveRateWindow(t *testing.T) {
	db := migratedSQLite(t)
	id := seedWP1(t, db, "", "")
	svc := &Service{DB: db, Logger: slog.Default()}
	for _, window := range []string{"0s", "-1m"} {
		_, err := svc.UpdateRoute(context.Background(), 0, id, UpdateInput{RateWindow: &window})
		if !errors.Is(err, ErrInvalidRouteField) {
			t.Errorf("window %q returned %v", window, err)
		}
	}
}
