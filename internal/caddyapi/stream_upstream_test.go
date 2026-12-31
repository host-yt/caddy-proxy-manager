package caddyapi

import (
	"encoding/json"
	"testing"
)

func TestStreamUpstreamNetworkAndFailover(t *testing.T) {
	t.Parallel()
	pool := []StreamUpstream{{Address: "10.0.0.1:53"}, {Address: "[fd00::2]:53"}}
	cases := []struct {
		name, proto, want string
		route             StreamRoute
	}{
		{"udp single", "udp", `{"handler":"proxy","upstreams":[{"dial":["udp/10.0.0.1:53"]}]}`,
			StreamRoute{UpstreamIP: "10.0.0.1", UpstreamPort: 53}},
		{"tcp single has no health checks", "tcp", `{"handler":"proxy","upstreams":[{"dial":["10.0.0.1:53"]}]}`,
			StreamRoute{UpstreamIP: "10.0.0.1", UpstreamPort: 53}},
		{"udp pool", "udp", `{"handler":"proxy","load_balancing":{"selection":{"policy":"first"}},"upstreams":[{"dial":["udp/10.0.0.1:53"]},{"dial":["udp/[fd00::2]:53"]}]}`,
			StreamRoute{Upstreams: pool, LBPolicy: "first"}},
		{"tcp pool fails over", "tcp", `{"handler":"proxy","health_checks":{"active":{"interval":"10s","timeout":"3s"},"passive":{"fail_duration":"15s","max_fails":1}},"load_balancing":{"selection":{"policy":"first"},"try_duration":"5s","try_interval":"250ms"},"upstreams":[{"dial":["tcp/10.0.0.1:53"]},{"dial":["tcp/[fd00::2]:53"]}]}`,
			StreamRoute{Upstreams: pool, LBPolicy: "first"}},
	}
	for _, tc := range cases {
		got, err := json.Marshal(buildProxyHandler(tc.proto, tc.route))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, got, tc.want)
		}
	}
}
