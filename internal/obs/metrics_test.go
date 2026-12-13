package obs

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Unknown request methods must share one label instead of minting a series each.
func TestMiddlewareBoundsMethodLabel(t *testing.T) {
	m := New()
	h := m.Middleware(http.NotFoundHandler())
	for _, method := range []string{http.MethodGet, "FOO1", "FOO2", "get"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/", nil))
	}
	families, err := m.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, f := range families {
		if f.GetName() != "hpg_http_requests_total" {
			continue
		}
		for _, s := range f.GetMetric() {
			for _, l := range s.GetLabel() {
				if l.GetName() == "method" {
					got[l.GetValue()] += s.GetCounter().GetValue()
				}
			}
		}
	}
	if len(got) != 2 || got[http.MethodGet] != 1 || got["OTHER"] != 3 {
		t.Fatalf("method label counts = %v, want map[GET:1 OTHER:3]", got)
	}
}
