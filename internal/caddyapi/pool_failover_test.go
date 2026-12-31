package caddyapi

import "testing"

func TestPoolFailoverDefaults(t *testing.T) {
	one := []Upstream{{Host: "10.0.0.1", Port: 80}}
	two := append([]Upstream{{Host: "10.0.0.2", Port: 80}}, one...)
	for name, tc := range map[string]struct {
		route    Route
		failDur  any
		statuses bool
	}{
		"single backend is never ejected": {Route{Upstreams: one}, nil, false},
		"pool skips a dead backend":       {Route{Upstreams: two}, "10s", false},
		"operator settings win":           {Route{Upstreams: two, HealthPassive: true, HealthFailDurationSecs: 60}, "60s", true},
	} {
		if retries := buildLoadBalancing(tc.route) != nil; retries != (len(tc.route.Upstreams) > 1) {
			t.Errorf("%s: retries=%v", name, retries)
		}
		passive, _ := buildHealthChecks(tc.route)["passive"].(map[string]any)
		if passive["fail_duration"] != tc.failDur || (passive["unhealthy_status"] != nil) != tc.statuses {
			t.Errorf("%s: passive=%v", name, passive)
		}
	}
}
