package httpserver

import (
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/config"
)

// contractRouter mounts every optional handler, so a route behind a nil check
// cannot escape the comparison. Handlers are never called.
func contractRouter() chi.Router {
	deps := Deps{Config: &config.Config{}}
	v := reflect.ValueOf(&deps).Elem()
	for i := range v.NumField() {
		f := v.Field(i)
		// Metrics and Redis need real constructors and add no /api routes.
		name := v.Type().Field(i).Name
		if name == "Metrics" || name == "RDB" {
			continue
		}
		if f.Kind() == reflect.Pointer && f.IsNil() && f.Type().Elem().Kind() == reflect.Struct {
			f.Set(reflect.New(f.Type().Elem()))
		}
	}
	return New(deps).mux
}

// Every /api route must be in openapi.json and the other way round.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	registered := map[string]bool{}
	err := chi.Walk(contractRouter(), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if strings.HasPrefix(route, "/api/") {
			// chi serves a sub-router root with and without the slash.
			registered[method+" "+strings.TrimSuffix(route, "/")] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile("handlers/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for path, item := range doc.Paths {
		if strings.HasSuffix(path, "/") {
			t.Errorf("openapi.json path has a trailing slash: %s", path)
		}
		for key := range item {
			switch m := strings.ToUpper(key); m {
			case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
				documented[m+" "+strings.TrimSuffix(path, "/")] = true
			}
		}
	}

	for _, op := range missing(registered, documented) {
		t.Errorf("registered but not in openapi.json: %s", op)
	}
	for _, op := range missing(documented, registered) {
		t.Errorf("in openapi.json but not registered: %s", op)
	}
}

func missing(from, in map[string]bool) []string {
	var out []string
	for op := range from {
		if !in[op] {
			out = append(out, op)
		}
	}
	sort.Strings(out)
	return out
}
