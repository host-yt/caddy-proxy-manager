package quota

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// openDB: reseller 7 subscribed to package 1 (2 clients, 3 services, 5 domains),
// overselling OFF. reseller 8 has no package (unlimited). Client 100/101 under
// reseller 7; plan 10 = 2-domain retail plan, plan 20 = internal npm plan.
func openDB(t *testing.T) *Service {
	t.Helper()
	store.SetDriver("sqlite3") // no FOR UPDATE in SQLite
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	for _, s := range []string{
		`CREATE TABLE reseller_plans (id INTEGER PRIMARY KEY, max_clients INTEGER, max_services_total INTEGER, max_domains_total INTEGER)`,
		`CREATE TABLE resellers (id INTEGER PRIMARY KEY, reseller_plan_id INTEGER, overselling_allowed INTEGER DEFAULT 0)`,
		`CREATE TABLE clients (id INTEGER PRIMARY KEY, reseller_id INTEGER)`,
		`CREATE TABLE plans (id INTEGER PRIMARY KEY, max_domains INTEGER, kind TEXT)`,
		`CREATE TABLE services (id INTEGER PRIMARY KEY, client_id INTEGER, plan_id INTEGER)`,
		`CREATE TABLE routes (id INTEGER PRIMARY KEY, service_id INTEGER)`,
		`INSERT INTO reseller_plans VALUES (1, 2, 3, 5)`,
		`INSERT INTO resellers (id, reseller_plan_id, overselling_allowed) VALUES (7, 1, 0), (8, NULL, 0)`,
		`INSERT INTO clients (id, reseller_id) VALUES (100, 7), (101, 7), (300, NULL)`,
		`INSERT INTO plans (id, max_domains, kind) VALUES (10, 2, ''), (20, 1000000, 'npm')`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	return &Service{DB: func() *sql.DB { return db }}
}

func db(s *Service) *sql.DB { return s.DB() }

func TestClientQuota(t *testing.T) {
	s := openDB(t)
	ctx := context.Background()
	// 2 clients exist, max_clients=2 -> full.
	if err := s.CanCreateClient(ctx, db(s), 7); !errors.Is(err, ErrClientQuota) {
		t.Fatalf("want ErrClientQuota, got %v", err)
	}
	// No package -> unlimited.
	if err := s.CanCreateClient(ctx, db(s), 8); err != nil {
		t.Fatalf("unlimited reseller blocked: %v", err)
	}
	// No reseller -> never limited.
	if err := s.CanCreateClient(ctx, db(s), 0); err != nil {
		t.Fatalf("platform-direct blocked: %v", err)
	}
}

func TestServiceQuotaCountAndAllocation(t *testing.T) {
	s := openDB(t)
	ctx := context.Background()
	// Allocation: cap 5, plan 10 allocates 2. Two services fit (4), third would
	// exceed (6) -> ErrDomainQuota before the service-count cap (3) triggers.
	if err := s.CanCreateService(ctx, db(s), 7, 10); err != nil {
		t.Fatalf("first service should fit: %v", err)
	}
	db(s).Exec(`INSERT INTO services (id, client_id, plan_id) VALUES (1, 100, 10)`)
	if err := s.CanCreateService(ctx, db(s), 7, 10); err != nil {
		t.Fatalf("second service should fit: %v", err)
	}
	db(s).Exec(`INSERT INTO services (id, client_id, plan_id) VALUES (2, 101, 10)`)
	if err := s.CanCreateService(ctx, db(s), 7, 10); !errors.Is(err, ErrDomainQuota) {
		t.Fatalf("third service: want ErrDomainQuota (alloc 6>5), got %v", err)
	}
	// npm plan skips allocation; only the service-count cap applies (2<3 ok).
	if err := s.CanCreateService(ctx, db(s), 7, 20); err != nil {
		t.Fatalf("npm service should skip allocation: %v", err)
	}
	db(s).Exec(`INSERT INTO services (id, client_id, plan_id) VALUES (3, 100, 20)`)
	// Now 3 services >= max_services_total=3.
	if err := s.CanCreateService(ctx, db(s), 7, 20); !errors.Is(err, ErrServiceQuota) {
		t.Fatalf("want ErrServiceQuota, got %v", err)
	}
}

func TestRouteQuotaCountsAllPlans(t *testing.T) {
	s := openDB(t)
	ctx := context.Background()
	execQuotaFixture(t, s, `INSERT INTO services VALUES (1, 100, 10), (2, 101, 20)`)
	execQuotaFixture(t, s, `INSERT INTO routes (service_id) VALUES (2), (2), (2), (2)`)
	if err := s.CanCreateRoute(ctx, db(s), 7); err != nil {
		t.Fatalf("last slot should be available: %v", err)
	}
	execQuotaFixture(t, s, `INSERT INTO routes (service_id) VALUES (1)`)
	if err := s.CanCreateRoute(ctx, db(s), 7); !errors.Is(err, ErrDomainQuota) {
		t.Fatalf("shared cap with overselling off: want ErrDomainQuota, got %v", err)
	}
	execQuotaFixture(t, s, `UPDATE resellers SET overselling_allowed=1 WHERE id=7`)
	if err := s.CanCreateRoute(ctx, db(s), 7); !errors.Is(err, ErrDomainQuota) {
		t.Fatalf("shared cap with overselling on: want ErrDomainQuota, got %v", err)
	}
}

func TestAllocationAccountsForExistingRoutes(t *testing.T) {
	s := openDB(t)
	ctx := context.Background()
	execQuotaFixture(t, s, `INSERT INTO plans VALUES (30, 1, 'restricted'), (40, 3, 'restricted')`)
	execQuotaFixture(t, s, `INSERT INTO services VALUES (1, 100, 40), (2, 101, 20)`)
	execQuotaFixture(t, s, `INSERT INTO routes (service_id) VALUES (1), (1), (1), (2)`)

	// Downgrade leaves three routes in place, so it releases no capacity.
	if err := s.CanChangeClientPlan(ctx, db(s), 7, 100, 30); err != nil {
		t.Fatalf("downgrade should preserve existing routes: %v", err)
	}
	execQuotaFixture(t, s, `UPDATE services SET plan_id=30 WHERE id=1`)
	if err := s.CanCreateService(ctx, db(s), 7, 10); !errors.Is(err, ErrDomainQuota) {
		t.Fatalf("3 retained + 1 npm + 2 new: want ErrDomainQuota, got %v", err)
	}
	if err := s.CanChangeClientPlan(ctx, db(s), 7, 101, 40); !errors.Is(err, ErrDomainQuota) {
		t.Fatalf("3 retained on another client + 3 new: want ErrDomainQuota, got %v", err)
	}
	// The proposed lower allowance for the moving service must also account
	// for the routes it retains when another service reserves capacity.
	execQuotaFixture(t, s, `UPDATE services SET plan_id=40 WHERE id=2`)
	if err := s.CanChangeClientPlan(ctx, db(s), 7, 100, 30); !errors.Is(err, ErrDomainQuota) {
		t.Fatalf("3 retained on moving client + 3 reserved: want ErrDomainQuota, got %v", err)
	}
	execQuotaFixture(t, s, `UPDATE services SET plan_id=20 WHERE id=2`)
	if err := s.CanChangeClientPlan(ctx, db(s), 7, 100, 40); err != nil {
		t.Fatalf("upgrade to 3 counts the three existing routes only once: %v", err)
	}
	if err := s.CanCreateService(ctx, db(s), 7, 30); err != nil {
		t.Fatalf("3 retained + 1 npm + 1 new fits exactly: %v", err)
	}
}

func execQuotaFixture(t *testing.T, s *Service, statement string) {
	t.Helper()
	if _, err := db(s).Exec(statement); err != nil {
		t.Fatal(err)
	}
}

func TestUsageFor(t *testing.T) {
	s := openDB(t)
	ctx := context.Background()
	db(s).Exec(`INSERT INTO services (id, client_id, plan_id) VALUES (1, 100, 10)`)
	db(s).Exec(`INSERT INTO routes (service_id) VALUES (1), (1)`)
	u, err := s.UsageFor(ctx, 7)
	if err != nil {
		t.Fatalf("usage: %v", err)
	}
	if !u.Limited || u.Clients != 2 || u.Services != 1 || u.Domains != 2 ||
		u.MaxClients != 2 || u.MaxServices != 3 || u.MaxDomains != 5 {
		t.Fatalf("unexpected usage: %+v", u)
	}
}
