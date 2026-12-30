package provider

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func TestClientCreateKeepsIDWhenReadFails(t *testing.T) {
	ctx := t.Context()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/clients":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":7,"user_id":9}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/clients/7":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	res := &clientResource{client: NewClient(srv.URL, "k")}
	var sr resource.SchemaResponse
	res.Schema(ctx, resource.SchemaRequest{}, &sr)
	typ := sr.Schema.Type().TerraformType(ctx).(tftypes.Object)
	vals := map[string]tftypes.Value{}
	for name, at := range typ.AttributeTypes {
		vals[name] = tftypes.NewValue(at, nil)
	}
	vals["email"] = tftypes.NewValue(tftypes.String, "a@example.test")
	vals["name"] = tftypes.NewValue(tftypes.String, "Acme")
	vals["password"] = tftypes.NewValue(tftypes.String, "correct-horse-1")
	raw := tftypes.NewValue(typ, vals)
	req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: sr.Schema, Raw: raw}, Config: tfsdk.Config{Schema: sr.Schema, Raw: raw}}
	resp := resource.CreateResponse{State: tfsdk.State{Schema: sr.Schema, Raw: tftypes.NewValue(typ, nil)}}
	res.Create(ctx, req, &resp)
	var id int64
	resp.State.GetAttribute(ctx, pathRoot("id"), &id)
	if !resp.Diagnostics.HasError() || id != 7 {
		t.Fatalf("state id = %d, want 7 after failed read, diagnostics = %v", id, resp.Diagnostics)
	}
}
