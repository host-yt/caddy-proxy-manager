package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
)

func TestDoctorPrintChecksKeepsFieldsOnOneLine(t *testing.T) {
	var out strings.Builder
	printChecks(&out, []check{{"café\tcheck", statusWarn, "detail\r\n\v\f\x1b\u009b\u2028\u202e\xff"}})
	got := out.String()
	if strings.Count(got, "\n") != 2 || strings.ContainsAny(got, "\t\r\v\f\x1b\u009b\u2028\u202e") {
		t.Fatalf("unexpected table delimiters or controls: %q", got)
	}
	for _, want := range []string{`café\tcheck`, `detail\r\n\v\f\x1b\u009b\u2028\u202e`} {
		if !strings.Contains(got, want) {
			t.Errorf("output %q does not contain %q", got, want)
		}
	}
}

func TestDoctorNodeAdminBindDecodesJSON(t *testing.T) {
	for _, tc := range []struct {
		name, body, detailPrefix string
		status                   checkStatus
	}{
		{"socket", `"unix\u002f/run/caddy.sock|0666"`, "filesystem socket unix//run/caddy.sock|0666", statusPass},
		{"TCP", `"localhost:2019"`, "TCP localhost:2019", statusPass},
		{"null", `null`, "Caddy default bind", statusPass},
		{"empty string", `""`, "Caddy default bind", statusPass},
		{"wrong type", `{"listen":"localhost:2019"}`, "could not verify Caddy bind", statusWarn},
		{"malformed", `"unix//run/caddy.sock`, "could not verify Caddy bind", statusWarn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/config/admin/listen" {
					http.NotFound(w, r)
					return
				}
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()

			got := doctorNodeAdminBind(t.Context(), caddyapi.New(srv.URL), "node")
			if got.status != tc.status || !strings.HasPrefix(got.detail, tc.detailPrefix) {
				t.Fatalf("got %+v; want %s with detail beginning %q", got, tc.status, tc.detailPrefix)
			}
		})
	}
}
