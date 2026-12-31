package accesslog

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

func TestBandwidthDaysFromStoredRollups(t *testing.T) {
	db := openResolveTestDB(t)
	s := New(func() *sql.DB { return db }, 100)
	ctx := context.Background()
	start := time.Date(2026, 6, 25, 22, 0, 0, 0, time.UTC)
	if err := s.InsertBatch(ctx, "", []Entry{
		{RouteID: 1, TS: start, BytesResp: 10},
		{RouteID: 1, TS: start.Add(time.Hour), BytesResp: 20},
		{RouteID: 1, TS: start.Add(2 * time.Hour), BytesResp: 40},
		{RouteID: 2, TS: start, BytesResp: 80},
	}); err != nil {
		t.Fatal(err)
	}
	days, err := s.BandwidthDaySeries(ctx, 1, start, start.Add(2*time.Hour))
	if err != nil || len(days) != 2 || days[0].Bytes != 30 || days[1].Bytes != 40 {
		t.Fatalf("daily totals = %+v, err = %v, want 30 then 40", days, err)
	}
}

func TestLogTimestampUsesUTCForRangeQueries(t *testing.T) {
	line := caddyLogLine{TS: 1700000000, Request: caddyLogReq{Host: "own.example", URI: "/"}}
	e, ok := toEntry(nil, line)
	if !ok || e.TS.Location() != time.UTC || e.TS.Unix() != 1700000000 {
		t.Fatalf("entry timestamp = %v, ok = %v", e.TS, ok)
	}
}

func TestNormalizeAnalyticsLimit(t *testing.T) {
	tests := []struct {
		name  string
		limit int
		want  int
	}{
		{name: "default", limit: 0, want: defaultAnalyticsLimit},
		{name: "negative", limit: -1, want: defaultAnalyticsLimit},
		{name: "inside cap", limit: 25, want: 25},
		{name: "capped", limit: maxAnalyticsLimit + 1, want: maxAnalyticsLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := normalizeAnalyticsLimit(tt.limit); got != tt.want {
				t.Fatalf("normalizeAnalyticsLimit(%d) = %d, want %d", tt.limit, got, tt.want)
			}
		})
	}
}

func TestNormalizeAnalyticsRange(t *testing.T) {
	to := time.Date(2026, 6, 25, 12, 0, 0, 0, time.UTC)

	from, gotTo := normalizeAnalyticsRange(time.Time{}, to)
	if !gotTo.Equal(to) {
		t.Fatalf("to = %s, want %s", gotTo, to)
	}
	if want := to.Add(-defaultAnalyticsWindow); !from.Equal(want) {
		t.Fatalf("default from = %s, want %s", from, want)
	}

	from, _ = normalizeAnalyticsRange(to.Add(-maxAnalyticsWindow-time.Hour), to)
	if want := to.Add(-maxAnalyticsWindow); !from.Equal(want) {
		t.Fatalf("capped from = %s, want %s", from, want)
	}

	from, _ = normalizeAnalyticsRange(to, to)
	if want := to.Add(-defaultAnalyticsWindow); !from.Equal(want) {
		t.Fatalf("non-forward range from = %s, want %s", from, want)
	}
}

func TestNormalizeTrafficStep(t *testing.T) {
	if got := normalizeTrafficStep(0); got != defaultTrafficStep {
		t.Fatalf("zero step = %s, want %s", got, defaultTrafficStep)
	}
	if got := normalizeTrafficStep(time.Second); got != minTrafficStep {
		t.Fatalf("small step = %s, want %s", got, minTrafficStep)
	}
	if got := normalizeTrafficStep(15 * time.Minute); got != 15*time.Minute {
		t.Fatalf("valid step = %s, want 15m", got)
	}
}
