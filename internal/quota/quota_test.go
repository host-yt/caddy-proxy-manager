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
		`CREATE TABLE plans (id INTEGER PRIMARY KEY, max_domains INTEGER, kind TEXT,
			name TEXT, node_group_id INTEGER DEFAULT 1, reseller_id INTEGER)`,
		`CREATE TABLE services (id INTEGER PRIMARY KEY, client_id INTEGER, plan_id INTEGER)`,
		`CREATE TABLE routes (id INTEGER PRIMARY KEY, service_id INTEGER)`,
		`INSERT INTO reseller_plans VALUES (1, 2, 3, 5)`,
		`INSERT INTO resellers (id, reseller_plan_id, overselling_allowed) VALUES (7, 1, 0), (8, NULL, 0)`,
		`INSERT INTO clients (id, reseller_id) VALUES (100, 7), (101, 7), (300, NULL)`,
		`INSERT INTO plans (id, max_domains, kind, name) VALUES (10, 2, '', 'basic'), (20, 1000000, 'npm', '_admin-self')`,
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

func TestNPMAllocation(t *testing.T) {
	s := openDB(t)
	ctx := t.Context()
	if _, err := db(s).Exec(`INSERT INTO plans (id,max_domains,kind,name,node_group_id,reseller_id) VALUES
		(21,1000000,'npm','_admin-self-2',2,NULL),
		(22,1000000,'npm','_admin-self-3',3,7),
		(23,1000000,'npm','_admin-self-4',1,NULL),
		(24,1000000,'npm','retail',1,NULL),
		(25,4,'npm','custom',1,7),
		(26,0,'npm','unlimited',1,7),
		(27,1000000,'restricted','_admin-self-5',5,NULL),
		(28,1000000,'npm','_admin-self-0-2-12',2,NULL),
		(29,1000000,'npm','_admin-self-0-2-1',2,7),
		(30,1000000,'npm','_admin-self-0-2-2',1,NULL),
		(31,1000000,'npm','_admin-self-0-2-0',2,NULL),
		(32,1000000,'npm','_admin-self-0-2-01',2,NULL),
		(33,1000000,'npm','_admin-self-0-2-1x',2,NULL),
		(34,1000000,'npm','_ADMIN-self-0-2-3',2,NULL),
		(35,1000000,'restricted','_admin-self-0-2-4',2,NULL)`); err != nil {
		t.Fatal(err)
	}
	// Client 101 already consumes four of five domains. The internal hosts
	// subscription on client 100 counts only toward the service limit.
	if _, err := db(s).Exec("INSERT INTO services VALUES (1,100,20),(2,101,25)"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		plan int64
		want error
	}{
		{20, nil}, {21, nil}, {28, nil},
		{10, ErrDomainQuota}, {22, ErrDomainQuota}, {23, ErrDomainQuota},
		{24, ErrDomainQuota}, {25, ErrDomainQuota}, {26, ErrDomainQuota}, {27, ErrDomainQuota},
		{29, ErrDomainQuota}, {30, ErrDomainQuota}, {31, ErrDomainQuota}, {32, ErrDomainQuota},
		{33, ErrDomainQuota}, {34, ErrDomainQuota}, {35, ErrDomainQuota},
	} {
		if err := s.CanCreateService(ctx, db(s), 7, tc.plan); !errors.Is(err, tc.want) {
			t.Errorf("create with plan %d: got %v, want %v", tc.plan, err, tc.want)
		}
		if err := s.CanChangeClientPlan(ctx, db(s), 7, 100, tc.plan); !errors.Is(err, tc.want) {
			t.Errorf("switch to plan %d: got %v, want %v", tc.plan, err, tc.want)
		}
	}
	if _, err := db(s).Exec("DELETE FROM services WHERE client_id=101"); err != nil {
		t.Fatal(err)
	}
	if err := s.CanCreateService(ctx, db(s), 7, 25); err != nil {
		t.Fatalf("ordinary npm plan should fit alongside the internal plan: %v", err)
	}
}

func TestChangeClientPlanAllocationOverflow(t *testing.T) {
	s := openDB(t)
	ctx := t.Context()
	if _, err := db(s).Exec("INSERT INTO plans (id,max_domains,kind,name) VALUES (30,?,'restricted','large')",
		int64(1)<<62); err != nil {
		t.Fatal(err)
	}
	if err := s.CanChangeClientPlan(ctx, db(s), 7, 100, 30); err != nil {
		t.Fatalf("no services to move: %v", err)
	}
	if _, err := db(s).Exec("INSERT INTO services VALUES (1,100,10),(2,100,10)"); err != nil {
		t.Fatal(err)
	}
	// The product would wrap to MinInt64 and look like a reduction.
	if err := s.CanChangeClientPlan(ctx, db(s), 7, 100, 30); !errors.Is(err, ErrDomainQuota) {
		t.Fatalf("overflowing replacement: got %v, want ErrDomainQuota", err)
	}
}

func TestUnlimitedAllocationAfterDowngrade(t *testing.T) {
	s := openDB(t)
	ctx := t.Context()
	for _, stmt := range []string{
		"UPDATE reseller_plans SET max_clients=0, max_domains_total=0 WHERE id=1",
		`INSERT INTO plans (id,max_domains,kind,name) VALUES
			(30,0,'restricted','unlimited'), (31,3,'restricted','larger'), (32,1,'restricted','smaller')`,
		"INSERT INTO services VALUES (1,100,30),(2,101,10),(3,300,10)",
	} {
		if _, err := db(s).Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	checkGrowth := func(want error) {
		t.Helper()
		if err := s.CanCreateService(ctx, db(s), 7, 10); !errors.Is(err, want) {
			t.Errorf("finite service: got %v, want %v", err, want)
		}
		if err := s.CanChangeClientPlan(ctx, db(s), 7, 101, 31); !errors.Is(err, want) {
			t.Errorf("finite upgrade: got %v, want %v", err, want)
		}
	}
	checkGrowth(nil)
	if _, err := db(s).Exec("UPDATE reseller_plans SET max_domains_total=5 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	checkGrowth(ErrDomainQuota)
	if err := s.CanCreateService(ctx, db(s), 7, 20); err != nil {
		t.Errorf("exempt hosts plan: %v", err)
	}
	for _, plan := range []int64{10, 32} {
		if err := s.CanChangeClientPlan(ctx, db(s), 7, 101, plan); err != nil {
			t.Errorf("unchanged or reduced allocation on plan %d: %v", plan, err)
		}
	}
	if err := s.CanChangeClientPlan(ctx, db(s), 7, 100, 31); err != nil {
		t.Errorf("replacing unlimited service: %v", err)
	}
	t.Run("edit finite plan", func(t *testing.T) {
		tx, err := db(s).BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		changes, err := LockPlanChanges(ctx, tx, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			domains int
			want    error
		}{{2, nil}, {1, nil}, {3, ErrDomainQuota}} {
			if _, err := tx.ExecContext(ctx, "UPDATE plans SET max_domains=? WHERE id=10", tc.domains); err != nil {
				t.Fatal(err)
			}
			if err := changes.Check(ctx, tx); !errors.Is(err, tc.want) {
				t.Errorf("edit to %d domains: got %v, want %v", tc.domains, err, tc.want)
			}
		}
	})
	t.Run("transfer finite service", func(t *testing.T) {
		tx, err := db(s).BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		change, err := LockChange(ctx, tx, 7, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE clients SET reseller_id=7 WHERE id=300"); err != nil {
			t.Fatal(err)
		}
		if err := change.Check(ctx, tx); !errors.Is(err, ErrDomainQuota) {
			t.Errorf("transfer: got %v, want ErrDomainQuota", err)
		}
	})
	if _, err := db(s).Exec("UPDATE resellers SET overselling_allowed=1 WHERE id=7"); err != nil {
		t.Fatal(err)
	}
	checkGrowth(nil)
}

func TestRouteQuotaOversellAndNPM(t *testing.T) {
	s := openDB(t)
	ctx := context.Background()
	db(s).Exec(`INSERT INTO services (id, client_id, plan_id) VALUES (1, 100, 10), (2, 100, 20)`)

	// Overselling OFF + retail plan: no aggregate route check (allocation covers it).
	if err := s.CanCreateRoute(ctx, db(s), 7, 1); err != nil {
		t.Fatalf("retail route (no oversell) should pass: %v", err)
	}
	// Overselling OFF + npm service: REAL count enforced. Fill to cap (5).
	for i := 0; i < 5; i++ {
		db(s).Exec(`INSERT INTO routes (service_id) VALUES (2)`)
	}
	if err := s.CanCreateRoute(ctx, db(s), 7, 2); !errors.Is(err, ErrDomainQuota) {
		t.Fatalf("npm route at cap: want ErrDomainQuota, got %v", err)
	}
	// Overselling OFF + retail service: npm routes already used the whole cap,
	// so the retail allocation must not buy extra routes past it.
	if err := s.CanCreateRoute(ctx, db(s), 7, 1); !errors.Is(err, ErrDomainQuota) {
		t.Fatalf("retail route over real cap: want ErrDomainQuota, got %v", err)
	}
	// Overselling ON: retail service also real-counted.
	db(s).Exec(`UPDATE resellers SET overselling_allowed=1 WHERE id=7`)
	if err := s.CanCreateRoute(ctx, db(s), 7, 1); !errors.Is(err, ErrDomainQuota) {
		t.Fatalf("oversell at cap: want ErrDomainQuota, got %v", err)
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
