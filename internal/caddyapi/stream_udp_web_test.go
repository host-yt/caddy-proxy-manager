package caddyapi

import (
	"encoding/json"
	"strings"
	"testing"
)

// A UDP stream on 443 gets its own udp listener and never touches srv0.
func TestUDPStreamOnWebPort(t *testing.T) {
	r := StreamRoute{Protocol: "udp", ListenPort: 443, MatchMode: "any", UpstreamHost: "10.0.0.5", UpstreamPort: 51820}
	if SharesHTTPPort(r) {
		t.Fatal("udp/443 must not ride on the HTTP listener")
	}
	out, err := json.Marshal(buildLayer4App([]StreamRoute{r}))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"udp_443"`, `"udp/:443"`, `udp/10.0.0.5:51820`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("missing %s in %s", want, out)
		}
	}
}
