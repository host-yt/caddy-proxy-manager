package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func TestNodeCreateRegistration(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled types.Bool
		config  types.Bool
		path    string
		legacy  bool
	}{
		{"omitted", types.BoolUnknown(), types.BoolNull(), "/api/v1/nodes", false},
		{"enabled", types.BoolValue(true), types.BoolValue(true), "/api/v1/nodes", false},
		{"disabled", types.BoolValue(false), types.BoolValue(false), "/api/v1/nodes/disabled", false},
		{"disabled on older panel", types.BoolValue(false), types.BoolValue(false), "/api/v1/nodes/disabled", true},
		{"unresolved configuration", types.BoolUnknown(), types.BoolUnknown(), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := make(chan string, 8)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls <- r.Method + " " + r.URL.Path
				switch {
				case r.Method == http.MethodPost && r.URL.Path == tc.path && tc.legacy:
					http.NotFound(w, r)
				case r.Method == http.MethodPost && r.URL.Path == tc.path:
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"id":7}`))
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes/7":
					body := `{"id":7,"is_enabled":true}`
					if tc.path == "/api/v1/nodes/disabled" {
						body = `{"id":7,"is_enabled":false}`
					}
					_, _ = w.Write([]byte(body))
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			ctx := context.Background()
			res := &nodeResource{client: NewClient(srv.URL, "test")}
			var sr resource.SchemaResponse
			res.Schema(ctx, resource.SchemaRequest{}, &sr)
			empty := tftypes.NewValue(sr.Schema.Type().TerraformType(ctx), nil)
			plan := tfsdk.State{Schema: sr.Schema, Raw: empty}
			if diags := plan.Set(ctx, &nodeModel{Name: types.StringValue("n1"), Enabled: tc.enabled}); diags.HasError() {
				t.Fatal(diags)
			}
			resp := resource.CreateResponse{State: tfsdk.State{Schema: sr.Schema, Raw: empty}}
			cfg := tfsdk.State{Schema: sr.Schema, Raw: empty}
			if diags := cfg.Set(ctx, &nodeModel{Name: types.StringValue("n1"), Enabled: tc.config}); diags.HasError() {
				t.Fatal(diags)
			}
			res.Create(ctx, resource.CreateRequest{
				Config: tfsdk.Config{Schema: sr.Schema, Raw: cfg.Raw},
				Plan:   tfsdk.Plan{Schema: sr.Schema, Raw: plan.Raw},
			}, &resp)
			if tc.path == "" {
				if !resp.Diagnostics.HasError() || len(calls) != 0 {
					t.Fatal("unresolved enablement must fail before registration")
				}
				return
			}
			wantCalls := 2
			if tc.legacy {
				wantCalls = 1
			}
			if len(calls) != wantCalls {
				t.Fatalf("got %d requests, want %d", len(calls), wantCalls)
			}
			if got := <-calls; got != "POST "+tc.path {
				t.Fatalf("first request = %q", got)
			}
			if resp.Diagnostics.HasError() != tc.legacy {
				t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
			}
		})
	}
}
