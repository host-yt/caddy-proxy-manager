package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

// TestClientCRUD exercises the REST client against a stub server: auth header,
// /api/v1 prefixing, JSON round-trip, and 404 -> IsNotFound mapping.
func TestClientCRUD(t *testing.T) {
	var gotAuth, gotPath, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotMethod = r.Method
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/plans":
			json.NewEncoder(w).Encode(map[string]any{"id": 42})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/plans/42":
			json.NewEncoder(w).Encode(map[string]any{"id": 42, "name": "pro"})
		case r.URL.Path == "/api/v1/plans/999":
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"not found"}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"bad"}`))
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL+"/", "hpg_test_key") // trailing slash must be trimmed
	ctx := context.Background()

	var created struct {
		ID int64 `json:"id"`
	}
	if err := c.Post(ctx, "/plans", map[string]any{"name": "pro"}, &created); err != nil {
		t.Fatalf("post: %v", err)
	}
	if created.ID != 42 {
		t.Fatalf("post id = %d, want 42", created.ID)
	}
	if gotAuth != "Bearer hpg_test_key" {
		t.Fatalf("auth header = %q", gotAuth)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/plans" {
		t.Fatalf("post routed to %s %s", gotMethod, gotPath)
	}

	var got struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if err := c.Get(ctx, "/plans/42", &got); err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Name != "pro" {
		t.Fatalf("get name = %q", got.Name)
	}

	// 404 must map to IsNotFound.
	err := c.Get(ctx, "/plans/999", &got)
	if err == nil || !IsNotFound(err) {
		t.Fatalf("expected IsNotFound, got %v", err)
	}
	// Non-404 error surfaces the status + body.
	if err := c.Delete(ctx, "/plans/1"); err == nil || IsNotFound(err) {
		t.Fatalf("expected non-404 error, got %v", err)
	}
}

func TestClientRejectsRedirects(t *testing.T) {
	for _, tt := range []struct {
		name     string
		status   int
		location string
	}{
		{"found", http.StatusFound, "/unexpected"},
		{"temporary redirect", http.StatusTemporaryRedirect, "/unexpected"},
		{"permanent redirect", http.StatusPermanentRedirect, "/unexpected"},
		{"missing location", http.StatusTemporaryRedirect, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/clients" {
					t.Error("client followed the redirect")
					return
				}
				if tt.location != "" {
					w.Header().Set("Location", tt.location)
				}
				w.WriteHeader(tt.status)
				w.Write([]byte(`{"id":42}`))
			}))
			defer srv.Close()

			var out struct{ ID int }
			err := NewClient(srv.URL, "test-key").Post(context.Background(), "/clients", map[string]string{"password": "test-password"}, &out)
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.Status != tt.status {
				t.Errorf("Post error = %v, want APIError with status %d", err, tt.status)
			}
			if out.ID != 0 {
				t.Errorf("decoded redirect response into output: %+v", out)
			}
		})
	}
}

func TestValidateEndpoint(t *testing.T) {
	ok := map[string]string{
		"https://panel.example.com/":    "https://panel.example.com",
		"https://panel.example.com/hpg": "https://panel.example.com/hpg",
		"http://localhost:8080":         "http://localhost:8080",
		"http://127.0.0.1:18080":        "http://127.0.0.1:18080",
		"http://[::1]:8080":             "http://[::1]:8080",
	}
	for in, want := range ok {
		if got, err := validateEndpoint(in); err != nil || got != want {
			t.Errorf("validateEndpoint(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"http://panel.example.com", "http://10.0.0.5", "ftp://panel.example.com",
		"panel.example.com", "https://user:pw@panel.example.com", "https://panel.example.com?x=1",
		"https://panel.example.com#f", "https://panel.example.com/api/v1", "https://",
	} {
		if _, err := validateEndpoint(in); err == nil {
			t.Errorf("validateEndpoint(%q) accepted", in)
		}
	}
}

// Omitted optional bools must not be sent, so the server's secure defaults apply.
func TestPlanBodyOmitsUnknownBools(t *testing.T) {
	m := planModel{SSLEnabled: types.BoolUnknown(), WebsocketEnabled: types.BoolNull(), WildcardEnabled: types.BoolValue(false)}
	b := m.body()
	if _, ok := b["ssl_enabled"]; ok {
		t.Error("unknown ssl_enabled sent")
	}
	if _, ok := b["websocket_enabled"]; ok {
		t.Error("null websocket_enabled sent")
	}
	if v, ok := b["wildcard_enabled"]; !ok || v != false {
		t.Error("explicit wildcard_enabled=false dropped")
	}
}
