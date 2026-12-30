package routes

import (
	"context"
	"errors"
	"testing"
)

// Every create path funnels through Create - the NPM import builds both values
// out of an uploaded file - so the placeholder screen belongs here, not in the
// panel form. No DB is touched: the refusal happens before the first query.
func TestCreateRefusesUnsafePlaceholders(t *testing.T) {
	cases := []struct {
		name string
		in   CreateInput
	}{
		{"path prefix", CreateInput{Domain: "a.example", PathPrefix: "/{file./x}"}},
		{"redirect url", CreateInput{Domain: "a.example", Kind: "redirect", RedirectURL: "https://x/{env.DB_PASSWORD}"}},
		{"upstream host header", CreateInput{Domain: "a.example", UpstreamHostHeader: " {file./etc/passwd} "}},
	}
	for _, c := range cases {
		if _, err := (&Service{}).Create(context.Background(), 1, c.in); !errors.Is(err, ErrUnsafePlaceholder) {
			t.Errorf("%s: want ErrUnsafePlaceholder, got %v", c.name, err)
		}
	}
}

func TestCreateScreensBackendPort(t *testing.T) {
	t.Setenv("REDIS_ADDR", "10.9.9.9:10002")
	db := newPushTestDB(t)
	seedCapacityFixture(t, db, 10)
	svc := newMTLSCreateSvc(t, db)
	in := CreateInput{ServiceID: 1, Domain: "app.example", UpstreamPort: 10002, Disabled: true}
	if _, err := svc.Create(t.Context(), 1, in); !errors.Is(err, ErrInvalidRouteField) {
		t.Fatalf("reserved endpoint: %v", err)
	}
	in.UpstreamPort = 10003
	if _, err := svc.Create(t.Context(), 1, in); err != nil {
		t.Fatalf("other port: %v", err)
	}
}

func TestRoutePortRechecksBackendUnderLock(t *testing.T) {
	db := seedFanoutRoute(t)
	check, err := PrepareRoutePort(t.Context(), db, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET backend_ip_override='10.1.1.1' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackRouteWrite(tx)
	if err := check(tx, 8081); !errors.Is(err, ErrServiceChanged) {
		t.Fatalf("changed backend: %v", err)
	}
}

func TestRoutePrefixReservesPortal(t *testing.T) {
	svc := quietService(seedFanoutRoute(t))
	ctx := context.Background()
	for _, prefix := range []string{
		"/hpg-portal/oauth/complete", " HPG-Portal ", "/hpg-portal/", "/hpg-", "/H*", "/%68pg-portal", "//hpg-portal/login",
	} {
		in := CreateInput{ServiceID: 1, Domain: "app.example.com", PathPrefix: prefix, UpstreamPort: 8081}
		if _, err := svc.Create(ctx, 1, in); !errors.Is(err, ErrInvalidDomain) {
			t.Errorf("create %q: %v", prefix, err)
		}
		if changed, err := svc.UpdateRoute(ctx, 1, 1, UpdateInput{PathPrefix: &prefix}); changed || !errors.Is(err, ErrInvalidDomain) {
			t.Errorf("update %q: changed=%v err=%v", prefix, changed, err)
		}
	}
	for raw, want := range map[string]string{"": "", "/": "/", " api ": "/api", "/hpg/": "/hpg/", "/hpg-tools": "/hpg-tools"} {
		if got, valid := NormalizePathPrefix(raw); !valid || got != want {
			t.Errorf("prefix %q: got %q valid=%v", raw, got, valid)
		}
	}
}

func TestRouteStateRejectsPathBraces(t *testing.T) {
	svc := quietService(seedFanoutRoute(t))
	for _, path := range []string{"/{env.X}", "/{http.request.uri}", "/a{", "/b}"} {
		st := RouteState{Kind: "redirect", PathPrefix: path}
		if err := checkRouteState(t.Context(), nil, 1, 7, st, routePlan{path: true}); !errors.Is(err, ErrUnsafePlaceholder) {
			t.Errorf("path %q: got %v", path, err)
		}
		if changed, err := svc.UpdateRoute(t.Context(), 1, 1, UpdateInput{PathPrefix: &path}); changed || !errors.Is(err, ErrUnsafePlaceholder) {
			t.Errorf("update %q: changed=%v err=%v", path, changed, err)
		}
	}
}
