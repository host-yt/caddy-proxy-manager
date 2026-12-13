package metrics

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestScrapeRejectsRedirect(t *testing.T) {
	var redirected atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	})
	mux.HandleFunc("GET /other", func(w http.ResponseWriter, _ *http.Request) {
		redirected.Store(true)
		fmt.Fprintln(w, "caddy_http_requests_total 42")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	p := New(nil, nil)
	_, err := p.scrape(t.Context(), 7, server.URL)
	if err == nil || err.Error() != "status 302" {
		t.Errorf("scrape error = %v, want status 302", err)
	}
	if redirected.Load() {
		t.Error("scrape sent a request to the redirect destination")
	}
}

func TestScrapeDirectMetrics(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "caddy_http_requests_total 42")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	p := New(nil, nil)
	sample, err := p.scrape(t.Context(), 7, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if sample.NodeID != 7 || sample.RequestsTotal != 42 {
		t.Errorf("scrape sample = %+v, want node 7 with 42 requests", sample)
	}
}

func TestSplitMetric(t *testing.T) {
	cases := []struct {
		line string
		name string
		host string
		val  float64
	}{
		{`caddy_http_requests_total 42`, "caddy_http_requests_total", "", 42},
		{`caddy_http_requests_total 42 1710000000000`, "caddy_http_requests_total", "", 42},
		{`caddy_http_requests_total{server_name="a b"} 7 1710000000000`, "caddy_http_requests_total", "a b", 7},
		{`caddy_http_requests_total{server_name="x"} 3`, "caddy_http_requests_total", "x", 3},
	}
	for _, c := range cases {
		name, labels, val, ok := splitMetric(c.line)
		if !ok || name != c.name || val != c.val || labels["server_name"] != c.host {
			t.Errorf("%q -> %q %v %v %v", c.line, name, labels, val, ok)
		}
	}
	if _, _, _, ok := splitMetric("lonely"); ok {
		t.Error("value-less line accepted")
	}
}
