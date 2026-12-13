package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/quota"
)

func TestHostsCreateResellerQuotas(t *testing.T) {
	for _, tt := range []struct {
		name        string
		setup       []string
		wantErr     error
		wantNewRows bool
	}{
		{"client cap", []string{"UPDATE reseller_plans SET max_clients=1 WHERE id=42"}, quota.ErrClientQuota, false},
		{"service cap rolls back new client and plan", []string{"UPDATE reseller_plans SET max_services_total=1 WHERE id=42"}, quota.ErrServiceQuota, false},
		{"domain cap rolls back new client, plan and service", []string{"UPDATE reseller_plans SET max_domains_total=1 WHERE id=42"}, quota.ErrDomainQuota, false},
		{"reuse client and service at capacity", []string{
			"UPDATE reseller_plans SET max_clients=1, max_services_total=1 WHERE id=42",
			"UPDATE clients SET user_id=2 WHERE id=1",
			"UPDATE services SET backend_ip='0.0.0.0' WHERE id=1",
			"UPDATE plans SET name='_admin-self', kind='npm' WHERE id=1",
		}, nil, false},
		{"provision within limits", []string{"UPDATE reseller_plans SET max_clients=2, max_services_total=2, max_domains_total=2 WHERE id=42"}, nil, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db := mtlsTLSEditDB(t)
			for _, q := range append([]string{
				"INSERT INTO reseller_plans (id,name) VALUES (42,'quota test')",
				"INSERT INTO resellers (id,name,slug,reseller_plan_id) VALUES (1,'quota test','quota-test',42)",
				"INSERT INTO reseller_plan_node_groups (reseller_plan_id,node_group_id) VALUES (42,1)",
				"INSERT INTO users (id,email,password_hash,role,reseller_id) VALUES (2,'reseller@example.test','x','admin',1)",
				"UPDATE clients SET reseller_id=1 WHERE id=1",
			}, tt.setup...) {
				if _, err := db.Exec(q); err != nil {
					t.Fatalf("seed %q: %v", q, err)
				}
			}
			h := editFormHandlers(t, db)
			h.AdminScope = adminscope.New(h.DB)
			h.Routes.Quota = &quota.Service{DB: h.DB}
			form := url.Values{
				"domain": {"quota.example"}, "kind": {"redirect"}, "redirect_url": {"https://example.com/"},
				"node_group_id": {"1"},
			}
			req := httptest.NewRequest(http.MethodPost, "/admin/hosts/new", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(middleware.ContextWithSession(req.Context(),
				&auth.Session{UserID: 2, Role: "admin", ResellerID: 1}))
			rec := httptest.NewRecorder()
			h.HostsCreate(rec, req)
			wantRoutes, wantProvisioned := 1, 1
			if tt.wantNewRows {
				wantProvisioned++
			}
			if tt.wantErr != nil {
				if !strings.Contains(rec.Body.String(), tt.wantErr.Error()) {
					t.Fatalf("expected %v; status=%d location=%q", tt.wantErr, rec.Code, rec.Header().Get("Location"))
				}
			} else {
				if rec.Code != http.StatusSeeOther {
					t.Fatalf("expected successful redirect; status=%d", rec.Code)
				}
				wantRoutes++
				var owner, verified int
				wantOwner := 1
				if tt.wantNewRows {
					wantOwner = 2
				}
				if err := db.QueryRow("SELECT service_id, domain_verified FROM routes WHERE domain='quota.example'").Scan(&owner, &verified); err != nil || owner != wantOwner || verified != 0 {
					t.Fatalf("unexpected service or verification state, got service=%d verified=%d err=%v", owner, verified, err)
				}
			}
			var clients, plans, services, routes int
			err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM clients), (SELECT COUNT(*) FROM plans),
				(SELECT COUNT(*) FROM services), (SELECT COUNT(*) FROM routes)`).Scan(&clients, &plans, &services, &routes)
			if err != nil || clients != wantProvisioned || plans != wantProvisioned || services != wantProvisioned || routes != wantRoutes {
				t.Fatalf("unexpected counts: clients=%d plans=%d services=%d routes=%d (want %d/%d/%d/%d; err=%v)",
					clients, plans, services, routes, wantProvisioned, wantProvisioned, wantProvisioned, wantRoutes, err)
			}
		})
	}
}
