package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// is_enabled must ride on the registration itself; against a panel that does
// not echo it, a node meant to be disabled is disabled right after create.
func TestNodeCreateSendsEnablement(t *testing.T) {
	for _, tc := range []struct {
		name        string
		enabled     any // nil = unknown (not configured)
		echo        bool
		wantField   bool
		wantPatched bool
	}{
		{"omitted", nil, true, false, false},
		{"enabled", true, true, true, false},
		{"disabled", false, true, true, false},
		{"disabled on older panel", false, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var body, patch map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPost:
					_ = json.NewDecoder(r.Body).Decode(&body)
					w.WriteHeader(http.StatusCreated)
					if tc.echo {
						enabled := body["is_enabled"] != false
						_ = json.NewEncoder(w).Encode(map[string]any{"id": 7, "is_enabled": enabled})
					} else {
						_, _ = w.Write([]byte(`{"id":7}`))
					}
				case http.MethodPatch:
					_ = json.NewDecoder(r.Body).Decode(&patch)
					_, _ = w.Write([]byte(`{}`))
				default:
					_, _ = w.Write([]byte(`{"id":7,"name":"n1","is_enabled":false}`))
				}
			}))
			defer srv.Close()

			res := &nodeResource{client: NewClient(srv.URL, "k")}
			var sr resource.SchemaResponse
			res.Schema(ctx, resource.SchemaRequest{}, &sr)
			typ := sr.Schema.Type().TerraformType(ctx).(tftypes.Object)
			vals := map[string]tftypes.Value{}
			for name, at := range typ.AttributeTypes {
				vals[name] = tftypes.NewValue(at, tftypes.UnknownValue)
			}
			vals["name"] = tftypes.NewValue(tftypes.String, "n1")
			vals["api_url"] = tftypes.NewValue(tftypes.String, "http://10.8.0.2:2021")
			vals["node_group_id"] = tftypes.NewValue(tftypes.Number, 1)
			vals["max_routes"] = tftypes.NewValue(tftypes.Number, 10)
			if tc.enabled != nil {
				vals["is_enabled"] = tftypes.NewValue(tftypes.Bool, tc.enabled)
			}
			raw := tftypes.NewValue(typ, vals)
			req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: sr.Schema, Raw: raw}, Config: tfsdk.Config{Schema: sr.Schema, Raw: raw}}
			resp := resource.CreateResponse{State: tfsdk.State{Schema: sr.Schema, Raw: tftypes.NewValue(typ, nil)}}
			res.Create(ctx, req, &resp)

			if resp.Diagnostics.HasError() {
				t.Fatalf("create: %v", resp.Diagnostics)
			}
			got, ok := body["is_enabled"]
			if ok != tc.wantField || (ok && got != tc.enabled) {
				t.Fatalf("create body is_enabled = %v (present %v), want %v (present %v)", got, ok, tc.enabled, tc.wantField)
			}
			// The disable PATCH carries the flag alone: replaying other fields
			// could be rejected and leave the node enabled.
			if (patch != nil) != tc.wantPatched || (patch != nil && (patch["is_enabled"] != false || len(patch) != 1)) {
				t.Fatalf("patch = %v, want patched=%v with only is_enabled=false", patch, tc.wantPatched)
			}
		})
	}
}
