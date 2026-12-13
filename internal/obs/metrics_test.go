package obs

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMiddlewareBoundsRequestMethodLabels(t *testing.T) {
	m := New()
	for _, method := range []string{http.MethodPost, "QUERY", "CUSTOM", "post"} {
		handler := m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != method {
				t.Errorf("handler received method %q, want %q", r.Method, method)
			}
			http.Error(w, "test response", http.StatusMethodNotAllowed)
		}))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/", strings.NewReader("body")))
	}

	families, err := m.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, family := range families {
		switch family.GetName() {
		case "hpg_http_requests_total", "hpg_http_request_seconds",
			"hpg_http_request_bytes", "hpg_http_response_bytes":
		default:
			continue
		}
		checked++
		want := map[string]float64{http.MethodPost: 1, "QUERY": 1, "OTHER": 2}
		for _, metric := range family.GetMetric() {
			var method string
			for _, label := range metric.GetLabel() {
				if label.GetName() == "method" {
					method = label.GetValue()
				}
			}
			count := float64(metric.GetHistogram().GetSampleCount())
			if counter := metric.GetCounter(); counter != nil {
				count = counter.GetValue()
			}
			if expected, ok := want[method]; !ok || count != expected {
				t.Errorf("%s: unexpected sample count %v for method %q", family.GetName(), count, method)
			}
			delete(want, method)
		}
		if len(want) != 0 {
			t.Errorf("%s: missing method labels %v", family.GetName(), want)
		}
	}
	if checked != 4 {
		t.Errorf("checked %d HTTP metric families, want 4", checked)
	}
}
