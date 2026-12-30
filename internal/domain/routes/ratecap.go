package routes

import (
	"context"
	"fmt"
	"math/big"
	"time"
)

// PlanRateLimit applies a plan's rate_limit_rpm (requests per minute per
// visitor, 0 = unlimited) to a route's own limiter. A route without a limit
// gets the plan limit; one above it is clamped to it. Stored zero values take
// the emitter's defaults (1m, 100 events) before comparing.
func PlanRateLimit(enabled bool, window string, maxEvents, planRPM int) (bool, string, int) {
	if planRPM <= 0 {
		return enabled, window, maxEvents
	}
	if !enabled || RateExceedsPlan(window, maxEvents, planRPM) {
		return true, "1m", planRPM
	}
	return enabled, window, maxEvents
}

// RateExceedsPlan reports whether maxEvents per window is faster than planRPM
// requests per minute. An unparsable window counts as exceeding: it cannot be
// shown to be within the cap.
func RateExceedsPlan(window string, maxEvents, planRPM int) bool {
	if planRPM <= 0 {
		return false
	}
	if window == "" {
		window = "1m"
	}
	if maxEvents <= 0 {
		maxEvents = 100
	}
	d, err := time.ParseDuration(window)
	if err != nil || d <= 0 {
		return true
	}
	// events/window > rpm/minute, cross-multiplied exactly (no overflow, no
	// rounding of short windows).
	lhs := new(big.Int).Mul(big.NewInt(int64(maxEvents)), big.NewInt(int64(time.Minute)))
	rhs := new(big.Int).Mul(big.NewInt(int64(planRPM)), big.NewInt(int64(d)))
	return lhs.Cmp(rhs) > 0
}

// CheckPlanRate rejects an enabled route limiter faster than its service
// plan's rate_limit_rpm.
func (s *Service) CheckPlanRate(ctx context.Context, serviceID int64, enabled bool, window string, maxEvents int) error {
	return checkPlanRate(ctx, s.DB, serviceID, enabled, window, maxEvents)
}

func checkPlanRate(ctx context.Context, db rowQuerier, serviceID int64, enabled bool, window string, maxEvents int) error {
	if !enabled {
		return nil
	}
	var rpm int
	if err := db.QueryRowContext(ctx,
		`SELECT COALESCE(pl.rate_limit_rpm, 0) FROM services sv
		   LEFT JOIN plans pl ON pl.id = sv.plan_id WHERE sv.id = ?`, serviceID).Scan(&rpm); err != nil {
		return fmt.Errorf("plan rate limit lookup: %w", err)
	}
	if RateExceedsPlan(window, maxEvents, rpm) {
		return fmt.Errorf("%w: rate limit %d per %s exceeds the plan cap of %d requests per minute",
			ErrInvalidRouteField, maxEvents, window, rpm)
	}
	return nil
}
