package metrics

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSplitMetric(t *testing.T) {
	cases := []struct {
		line string
		name string
		val  float64
	}{
		{`caddy_http_requests_total 42`, "caddy_http_requests_total", 42},
		{`caddy_http_requests_total 42 1710000000000`, "caddy_http_requests_total", 42},
		{`caddy_http_requests_total{server_name="a b"} 7 1710000000000`, "caddy_http_requests_total", 7},
		{`caddy_http_requests_total{server_name="x"} 3`, "caddy_http_requests_total", 3},
	}
	for _, c := range cases {
		name, val, ok := splitMetric(c.line)
		if !ok || name != c.name || val != c.val {
			t.Errorf("%q -> %q %v %v", c.line, name, val, ok)
		}
	}
	if _, _, ok := splitMetric("lonely"); ok {
		t.Error("value-less line accepted")
	}
}

func TestParseResponseLimit(t *testing.T) {
	const body = "caddy_http_requests_total 42\n"
	const limit = int64(len(body))
	s, err := parse(strings.NewReader(body), 1, limit)
	if err != nil || s != (Sample{NodeID: 1, RequestsTotal: 42}) {
		t.Fatalf("at limit: sample = %+v, err = %v", s, err)
	}

	r := strings.NewReader(body + "# comment\n")
	s, err = parse(r, 1, limit)
	if err == nil || s != (Sample{}) {
		t.Fatalf("over limit: sample = %+v, err = %v", s, err)
	}
	if r.Len() == 0 {
		t.Fatal("parser consumed the rest of the response after hitting the limit")
	}
}

func TestScrapeGzipAggregates(t *testing.T) {
	const body = `caddy_http_requests_total{server_name="a.example"} 4
caddy_http_requests_total{server_name="b.example"} 6
caddy_http_request_errors_total{server_name="b.example"} 2
caddy_http_request_size_bytes_sum 12
caddy_http_response_size_bytes_sum 24
caddy_http_requests_in_flight 3
`
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = io.WriteString(gz, body)
		_ = gz.Close()
	}))
	defer node.Close()

	s, err := New(nil, nil).scrape(t.Context(), 7, node.URL)
	want := Sample{NodeID: 7, RequestsTotal: 10, ErrorsTotal: 2, BytesInTotal: 12, BytesOutTotal: 24, ActiveConns: 3}
	if err != nil || s != want {
		t.Fatalf("scrape: sample = %+v, err = %v; want %+v", s, err, want)
	}
}
