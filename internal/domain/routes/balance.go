package routes

import (
	"errors"
	"fmt"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
)

// BalanceSettings holds the route's public load-balancing and health settings.
type BalanceSettings struct {
	LBPolicy       string `json:"lb_policy"`
	LBHeaderField  string `json:"lb_header_field"`
	LBCookieName   string `json:"lb_cookie_name"`
	HealthURI      string `json:"health_uri"`
	HealthInterval int    `json:"health_interval"`
	HealthTimeout  int    `json:"health_timeout"`
	HealthStatus   int    `json:"health_expect_status"`
	HealthFails    int    `json:"health_fails"`
	HealthPassive  bool   `json:"health_passive"`
	HealthFailDur  int    `json:"health_fail_dur"`
	HealthMaxFails int    `json:"health_max_fails"`
	LBTryDuration  int    `json:"lb_try_duration_ms"`
	LBTryInterval  int    `json:"lb_try_interval_ms"`
}

// BalanceColumns lists the public settings on the routes table aliased as r.
const BalanceColumns = `COALESCE(r.lb_policy,''), COALESCE(r.lb_header_field,''), COALESCE(r.lb_cookie_name,''),
	COALESCE(r.health_active_uri,''), COALESCE(r.health_active_interval,10), COALESCE(r.health_active_timeout,5),
	COALESCE(r.health_active_status,0), COALESCE(r.health_active_fails,3), COALESCE(r.health_passive_enabled,0),
	COALESCE(r.health_passive_fail_dur,30), COALESCE(r.health_passive_max_fail,3),
	COALESCE(r.lb_try_duration_ms,5000), COALESCE(r.lb_try_interval_ms,250)`

// ScanArgs returns the destinations for BalanceColumns.
func (b *BalanceSettings) ScanArgs() []any {
	return []any{&b.LBPolicy, &b.LBHeaderField, &b.LBCookieName, &b.HealthURI, &b.HealthInterval,
		&b.HealthTimeout, &b.HealthStatus, &b.HealthFails, &b.HealthPassive, &b.HealthFailDur,
		&b.HealthMaxFails, &b.LBTryDuration, &b.LBTryInterval}
}

// BalancePatch leaves omitted fields unchanged. The cookie secret is write-only.
type BalancePatch struct {
	LBPolicy       *string `json:"lb_policy"`
	LBHeaderField  *string `json:"lb_header_field"`
	LBCookieName   *string `json:"lb_cookie_name"`
	LBCookieSecret *string `json:"lb_cookie_secret"`
	HealthURI      *string `json:"health_uri"`
	HealthInterval *int    `json:"health_interval"`
	HealthTimeout  *int    `json:"health_timeout"`
	HealthStatus   *int    `json:"health_expect_status"`
	HealthFails    *int    `json:"health_fails"`
	HealthPassive  *bool   `json:"health_passive"`
	HealthFailDur  *int    `json:"health_fail_dur"`
	HealthMaxFails *int    `json:"health_max_fails"`
	LBTryDuration  *int    `json:"lb_try_duration_ms"`
	LBTryInterval  *int    `json:"lb_try_interval_ms"`
}

var (
	ErrBalanceField = fmt.Errorf("%w: lb_header_field: enter a header name or query key for this policy", ErrInvalidRouteField)
	ErrHealthURI    = fmt.Errorf("%w: health_uri: enter a valid health check path", ErrInvalidRouteField)
)

func defaultBalanceSettings() BalanceSettings {
	return BalanceSettings{
		HealthInterval: 10, HealthTimeout: 5, HealthFails: 3, HealthFailDur: 30,
		HealthMaxFails: 3, LBTryDuration: 5000, LBTryInterval: 250,
	}
}

// Apply uses the host editor's normalization rules for supplied fields.
func (p BalancePatch) Apply(b BalanceSettings, weighted bool) (BalanceSettings, error) {
	if p.LBPolicy != nil {
		b.LBPolicy = *p.LBPolicy
		switch b.LBPolicy {
		case "", "round_robin", "least_conn", "ip_hash", "uri_hash", "header", "cookie",
			"random", "random_choose", "client_ip_hash", "query", "first":
		case "weighted_round_robin":
			if !weighted {
				b.LBPolicy = "round_robin"
			}
		default:
			b.LBPolicy = ""
		}
	}
	if p.LBHeaderField != nil {
		b.LBHeaderField = strings.TrimSpace(*p.LBHeaderField)
	}
	if (p.LBPolicy != nil || p.LBHeaderField != nil) && !caddyapi.ValidLBField(b.LBPolicy, b.LBHeaderField) {
		return b, ErrBalanceField
	}
	if p.LBCookieName != nil {
		b.LBCookieName = strings.TrimSpace(*p.LBCookieName)
	}
	if p.HealthURI != nil {
		b.HealthURI = strings.TrimSpace(*p.HealthURI)
		if b.HealthURI != "" {
			if !strings.HasPrefix(b.HealthURI, "/") {
				b.HealthURI = "/" + b.HealthURI
			}
			if !caddyapi.ValidHealthURI(b.HealthURI) {
				return b, ErrHealthURI
			}
		}
	}
	b.HealthInterval = balanceInt(p.HealthInterval, b.HealthInterval, 1, 300)
	b.HealthTimeout = balanceInt(p.HealthTimeout, b.HealthTimeout, 1, 60)
	if p.HealthStatus != nil {
		b.HealthStatus = *p.HealthStatus
		if b.HealthStatus < 100 || b.HealthStatus > 599 {
			b.HealthStatus = 0
		}
	}
	b.HealthFails = balanceInt(p.HealthFails, b.HealthFails, 1, 10)
	if p.HealthPassive != nil {
		b.HealthPassive = *p.HealthPassive
	}
	b.HealthFailDur = balanceInt(p.HealthFailDur, b.HealthFailDur, 1, 600)
	b.HealthMaxFails = balanceInt(p.HealthMaxFails, b.HealthMaxFails, 1, 10)
	b.LBTryDuration = balanceInt(p.LBTryDuration, b.LBTryDuration, 100, 300000)
	b.LBTryInterval = balanceInt(p.LBTryInterval, b.LBTryInterval, 0, 60000)
	return b, nil
}

func balanceInt(input *int, current, low, high int) int {
	if input == nil {
		return current
	}
	return min(max(*input, low), high)
}

func (s *Service) balanceCookieSecret(input *string) (string, error) {
	if input == nil {
		return "", nil
	}
	secret := strings.TrimSpace(*input)
	if secret == "" {
		return "", nil
	}
	if s.EncryptSecret == nil {
		return "", errors.New("route secret encryption unavailable")
	}
	return s.EncryptSecret(secret)
}
