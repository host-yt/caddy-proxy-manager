package routes

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// poisonNode is a Caddy that refuses any /load carrying `poison`, the way a
// real node refuses a config Coraza cannot parse: 400, whole config rejected.
type poisonNode struct {
	mu    sync.Mutex
	loads []string
	tries atomic.Int32
	srv   *httptest.Server
}

func newPoisonNode(t *testing.T) *poisonNode {
	t.Helper()
	n := &poisonNode{}
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/config/" {
			cfg := n.lastLoad()
			if cfg == "" {
				cfg = "{}"
			}
			_, _ = io.WriteString(w, cfg)
			return
		}
		if r.URL.Path != "/load" {
			_, _ = w.Write([]byte("null"))
			return
		}
		n.tries.Add(1)
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "poison") {
			http.Error(w, `{"error":"directive poison: unknown"}`, http.StatusBadRequest)
			return
		}
		n.mu.Lock()
		n.loads = append(n.loads, string(body))
		n.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(n.srv.Close)
	return n
}

func (n *poisonNode) lastLoad() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.loads) == 0 {
		return ""
	}
	return n.loads[len(n.loads)-1]
}

// HPG-SEC-006: one tenant's custom WAF directives used to take the whole
// node's config down - every other tenant on it lost its config too.
func TestPushNodeConfig_BadWAFDirectivesQuarantineOnlyTheirOwnRoute(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	node := newPoisonNode(t)
	nodeID := seedNodeAndRoute(t, db, node.srv.URL, "good.example")
	addRoute(t, db, nodeID, "bad.example")

	var badID int64
	if err := db.QueryRow(`SELECT id FROM routes WHERE domain = 'bad.example'`).Scan(&badID); err != nil {
		t.Fatalf("read route: %v", err)
	}
	if _, err := db.Exec(`UPDATE routes SET waf_enabled = 1, waf_directives = ? WHERE id = ?`,
		"SecRuleRemoveByTag poison", badID); err != nil {
		t.Fatalf("seed directives: %v", err)
	}

	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), WAFModuleAvailable: true}
	if err := svc.pushNodeConfig(ctx, nodeID); err != nil {
		t.Fatalf("one bad WAF block must not fail the whole node's push: %v", err)
	}

	live := node.lastLoad()
	if strings.Contains(live, "poison") {
		t.Error("the refused directive reached the node")
	}
	for _, h := range []string{"good.example", "bad.example"} {
		if !strings.Contains(live, h) {
			t.Errorf("%s is missing from the published config: %s", h, live)
		}
	}

	var reason, status string
	if err := db.QueryRow(`SELECT COALESCE(waf_quarantine_reason,''), COALESCE(last_compile_status,'')
	                         FROM routes WHERE id = ?`, badID).Scan(&reason, &status); err != nil {
		t.Fatalf("read quarantine: %v", err)
	}
	if reason == "" {
		t.Error("the quarantine reason was not recorded")
	}
	if status != compileQuarantined {
		t.Errorf("compile status = %q, want %q", status, compileQuarantined)
	}

	// The next push must not repeat the probe dance: the parked directives
	// stay out until they are edited.
	before := len(node.loads)
	if err := svc.pushNodeConfig(ctx, nodeID); err != nil {
		t.Fatalf("second push: %v", err)
	}
	if got := len(node.loads) - before; got != 1 {
		t.Errorf("a quarantined route cost %d loads on the next push, want 1", got)
	}

	// Editing the directives gives them another chance.
	if _, err := db.Exec(`UPDATE routes SET waf_directives = ? WHERE id = ?`,
		"SecRuleRemoveById 942100", badID); err != nil {
		t.Fatalf("edit directives: %v", err)
	}
	if err := svc.pushNodeConfig(ctx, nodeID); err != nil {
		t.Fatalf("third push: %v", err)
	}
	if !strings.Contains(node.lastLoad(), "SecRuleRemoveById 942100") {
		t.Error("edited directives must be retried, not held back by a stale quarantine")
	}
}

func TestWAFIsolationKeepsHealthySuppressions(t *testing.T) {
	db := newPushTestDB(t)
	node := newPoisonNode(t)
	nodeID := seedNodeAndRoute(t, db, node.srv.URL, "bad.example")
	for _, host := range []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example"} {
		addRoute(t, db, nodeID, host)
	}
	if _, err := db.Exec("INSERT INTO waf_rule_suppressions (rule_id, created_by) VALUES ('942100', 1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE routes SET waf_enabled = 1,
		waf_directives = CASE WHEN domain = 'bad.example' THEN 'SecRuleRemoveByTag poison' ELSE '' END`); err != nil {
		t.Fatal(err)
	}
	const directive = "SecRuleRemoveById 942100"
	svc := &Service{DB: db, Logger: slog.Default(), WAFModuleAvailable: true}
	for attempt := range 2 {
		if attempt == 1 {
			if _, err := db.Exec(`UPDATE routes SET waf_quarantine_fingerprint = ?,
				waf_quarantined_at = CASE WHEN domain = 'a.example' THEN CURRENT_TIMESTAMP ELSE '2000-01-01 00:00:00' END,
				waf_quarantine_reason = CASE WHEN domain = 'a.example'
					THEN 'node refused the config and too many routes carry custom WAF directives to test one by one'
					ELSE 'old refusal' END WHERE domain IN ('a.example','b.example')`, wafFingerprint(directive)); err != nil {
				t.Fatal(err)
			}
		}
		if err := svc.pushNodeConfig(t.Context(), nodeID); err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(node.lastLoad(), directive); got != 6 {
			t.Fatalf("got %d active suppressions, want 6", got)
		}
		var count int
		var host string
		if err := db.QueryRow("SELECT COUNT(*), COALESCE(MIN(domain),'') FROM routes WHERE waf_quarantined_at IS NOT NULL").Scan(&count, &host); err != nil {
			t.Fatal(err)
		}
		if count != 1 || host != "bad.example" {
			t.Fatalf("quarantined %d routes, first %q", count, host)
		}
	}
}

func TestWAFProbeBudgetResumesOnAnotherReplica(t *testing.T) {
	db := newPushTestDB(t)
	node := newPoisonNode(t)
	nodeID := seedNodeAndRoute(t, db, node.srv.URL, "a.example")
	for _, host := range []string{"b.example", "c.example", "d.example", "e.example", "f.example", "g.example", "bad.example"} {
		addRoute(t, db, nodeID, host)
	}
	if _, err := db.Exec(`UPDATE routes SET waf_enabled = 1, waf_directives =
		CASE WHEN domain = 'bad.example' THEN 'SecRuleRemoveByTag poison' ELSE 'SecRuleRemoveById 942100' END`); err != nil {
		t.Fatal(err)
	}
	// A literal address lets advanceRoute verify DNS without a resolver.
	addRoute(t, db, nodeID, "192.0.2.1")
	if _, err := db.Exec("UPDATE caddy_nodes SET public_ip = '192.0.2.1'"); err != nil {
		t.Fatal(err)
	}
	var routeID int64
	if err := db.QueryRow("SELECT id FROM routes WHERE domain = '192.0.2.1'").Scan(&routeID); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), WAFModuleAvailable: true}
	svc.advanceRoute(t.Context(), routeID)
	var status string
	if err := db.QueryRow("SELECT status FROM routes WHERE id = ?", routeID).Scan(&status); err != nil || status != "dns_ok" {
		t.Fatalf("pending isolation made the new route ineligible: %q, err=%v", status, err)
	}
	// Six loads including rollback cost 24 seconds on a four-second node.
	if got := node.tries.Swap(0); got > 6 || node.lastLoad() != "{}" {
		t.Fatalf("first push took %d loads or left a partial config live", got)
	}
	if marker, pending := readPending(t, db, nodeID); !pending || marker.attempts != 0 {
		t.Fatalf("missing continuation or backed off a healthy node: %+v", marker)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM routes WHERE waf_quarantined_at IS NOT NULL").Scan(&count); err != nil || count != 0 {
		t.Fatalf("group refusal quarantined %d routes, err=%v", count, err)
	}

	addRoute(t, db, nodeID, "new.example")
	other := &Service{DB: db, Logger: slog.Default(), WAFModuleAvailable: true}
	if err := other.markPushPending(t.Context(), db, nodeID); err != nil {
		t.Fatal(err)
	}
	makeDue(t, db)
	other.DrainPendingPushes(t.Context())
	if got := node.tries.Load(); got != 3 {
		t.Fatalf("resume took %d loads, want full, accepted prefix, singleton", got)
	}
	if live := node.lastLoad(); !strings.Contains(live, "new.example") || !strings.Contains(live, "192.0.2.1") || strings.Count(live, "SecRuleRemoveById 942100") != 7 {
		t.Fatal("resumed push lost the unrelated update or healthy suppressions")
	}
	var host string
	if err := db.QueryRow("SELECT COUNT(*), COALESCE(MIN(domain),'') FROM routes WHERE waf_quarantined_at IS NOT NULL").Scan(&count, &host); err != nil || count != 1 || host != "bad.example" {
		t.Fatalf("quarantined %d routes, first %q, err=%v", count, host, err)
	}
	if _, pending := readPending(t, db, nodeID); pending {
		t.Fatal("resumed push did not settle the marker")
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM node_push_pending WHERE waf_probe IS NOT NULL").Scan(&count); err != nil || count != 0 {
		t.Fatalf("stale cursors after success: %d, err=%v", count, err)
	}
}

func TestWAFProbeShortDeadlineKeepsRejectedBound(t *testing.T) {
	db := newPushTestDB(t)
	node := newPoisonNode(t)
	nodeID := seedNodeAndRoute(t, db, node.srv.URL, "bad.example")
	for _, host := range []string{"a.example", "b.example", "c.example"} {
		addRoute(t, db, nodeID, host)
	}
	if _, err := db.Exec(`UPDATE routes SET waf_enabled = 1, waf_directives =
		CASE WHEN domain = 'bad.example' THEN 'SecRuleRemoveByTag poison' ELSE 'SecRuleRemoveById 942100' END`); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), WAFModuleAvailable: true}
	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Second)
	defer cancel()
	if err := svc.pushNodeConfig(ctx, nodeID); !errors.Is(err, errWAFProbePending) || node.tries.Load() != 4 {
		t.Fatalf("expected one probe before yielding, loads=%d, err=%v", node.tries.Load(), err)
	}
	np, err := svc.buildNodePush(t.Context(), nodeID)
	if err != nil {
		t.Fatal(err)
	}
	np.pendingSeq = svc.pendingSeq(t.Context(), nodeID)
	cand := wafCandidates(np.built)
	if c, err := svc.wafCursor(t.Context(), nodeID, np, cand); err != nil || c.Accepted != 0 || c.Rejected != 2 {
		t.Fatalf("rejected group lost across retries: %+v, err=%v", c, err)
	}
	np.built[cand[0]].WAFDirectives = "SecRuleRemoveById 920420"
	if c, err := svc.wafCursor(t.Context(), nodeID, np, cand); err != nil || c.Rejected != len(cand) {
		t.Fatalf("edited directives reused a stale cursor: %+v, err=%v", c, err)
	}
}

func TestWAFRollbackSkipsNewerReplicaAndRequeues(t *testing.T) {
	testWAFRollbackWithConcurrentEdit(t, true)
}

func TestWAFRollbackRestoresSnapshotForQueuedEdit(t *testing.T) {
	testWAFRollbackWithConcurrentEdit(t, false)
}

func testWAFRollbackWithConcurrentEdit(t *testing.T, publishEdit bool) {
	t.Helper()
	db := newPushTestDB(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var loads atomic.Int32
	var live atomic.Value
	live.Store("{}")
	var target atomic.Int64
	other := &Service{DB: db, Logger: slog.Default(), WAFModuleAvailable: true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/config/" {
			_, _ = io.WriteString(w, live.Load().(string))
			return
		}
		if r.URL.Path != "/load" {
			return
		}
		body, _ := io.ReadAll(r.Body)
		switch loads.Add(1) {
		case 1:
			http.Error(w, "config refused", http.StatusBadRequest)
		case 3:
			if _, err := db.Exec("UPDATE routes SET waf_directives = 'SecRuleRemoveById 920420'"); err != nil {
				t.Error(err)
			}
			if publishEdit {
				// An older replica can publish without the shared lock.
				if err := other.Resync(t.Context(), target.Load()); err != nil {
					t.Error(err)
				}
			} else {
				// The edit committed, but its publisher is waiting for the lock.
				if err := other.markPushPending(t.Context(), db, target.Load()); err != nil {
					t.Error(err)
				}
			}
			cancel()
			http.Error(w, "probe interrupted", http.StatusServiceUnavailable)
		default:
			live.Store(string(body))
		}
	}))
	defer srv.Close()
	nodeID := seedNodeAndRoute(t, db, srv.URL, "good.example")
	target.Store(nodeID)
	if _, err := db.Exec("UPDATE routes SET waf_enabled = 1, waf_directives = 'SecRuleRemoveById 942100'"); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), WAFModuleAvailable: true}
	// Start at seq 1. The edit requests seq 2, but pushed_seq stays at 0
	// until the other replica actually publishes.
	err := svc.Resync(ctx, nodeID)
	if publishEdit {
		if err == nil || !strings.Contains(err.Error(), "skipped WAF rollback") {
			t.Fatalf("expected superseded rollback, got %v", err)
		}
		if loads.Load() != 4 || !strings.Contains(live.Load().(string), "SecRuleRemoveById 920420") {
			t.Fatal("rollback overwrote the newer replica's successful push")
		}
	} else if err == nil || loads.Load() != 4 || live.Load().(string) != "{}" {
		t.Fatalf("queued edit prevented snapshot restoration: loads=%d, err=%v", loads.Load(), err)
	}
	if r, pending := readPending(t, db, nodeID); !pending || r.seq != 3 {
		t.Fatalf("canceled recovery failed to re-arm the marker: %+v", r)
	}
}

func TestPublishLockSharedAcrossMySQLSessions(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()
	prev := store.Driver()
	store.SetDriver("mysql")
	defer store.SetDriver(prev)
	nodeID := time.Now().UnixNano()
	name := fmt.Sprintf("hpg_publish_%d", nodeID)
	svc := &Service{DB: db}
	ctx, cancel := context.WithCancel(t.Context())
	unlock, err := svc.lockPublish(ctx, nodeID)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	var free int
	err = db.QueryRow("SELECT IS_FREE_LOCK(?)", name).Scan(&free)
	unlock()
	if err != nil || free != 0 {
		t.Fatalf("second session saw free=%d while publishing, err=%v", free, err)
	}
	if err := db.QueryRow("SELECT IS_FREE_LOCK(?)", name).Scan(&free); err != nil || free != 1 {
		t.Fatalf("lock leaked after cancellation: free=%d, err=%v", free, err)
	}
}

func TestWAFProbeFailureIsRetried(t *testing.T) {
	db := newPushTestDB(t)
	var loads atomic.Int32
	var live atomic.Value
	live.Store("{}")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/config/" {
			_, _ = io.WriteString(w, live.Load().(string))
			return
		}
		if r.URL.Path != "/load" {
			return
		}
		body, _ := io.ReadAll(r.Body)
		switch loads.Add(1) {
		case 2:
			http.Error(w, "config refused", http.StatusBadRequest)
		case 4:
			http.Error(w, "retry in 400 ms", http.StatusServiceUnavailable)
		default:
			live.Store(string(body))
		}
	}))
	defer srv.Close()
	nodeID := seedNodeAndRoute(t, db, srv.URL, "good.example")
	if _, err := db.Exec("UPDATE routes SET waf_enabled = 1, waf_directives = 'SecRuleRemoveById 942100'"); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), WAFModuleAvailable: true}
	if err := svc.pushNodeConfig(t.Context(), nodeID); err != nil {
		t.Fatal(err)
	}
	previous := live.Load().(string)
	if !strings.Contains(previous, "SecRuleRemoveById 942100") {
		t.Fatal("initial push missing healthy suppression")
	}
	addRoute(t, db, nodeID, "new.example")
	if err := svc.pushNodeConfig(t.Context(), nodeID); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("expected probe failure, got %v", err)
	}
	if live.Load().(string) != previous {
		t.Fatal("failed probe left the node off its last known-good config")
	}
	if err := svc.pushNodeConfig(t.Context(), nodeID); err != nil {
		t.Fatal(err)
	}
	if got := live.Load().(string); !strings.Contains(got, "new.example") || !strings.Contains(got, "SecRuleRemoveById 942100") {
		t.Fatal("retry did not publish the new route alongside the healthy suppression")
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM routes WHERE waf_quarantined_at IS NOT NULL").Scan(&count); err != nil || count != 0 {
		t.Fatalf("quarantined %d routes, err=%v", count, err)
	}
}

func TestWAFCanceledProbeStillAttemptsRollback(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const previous = `{"apps":{}}`
	var loads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/config/" {
			_, _ = io.WriteString(w, previous)
			return
		}
		body, _ := io.ReadAll(r.Body)
		switch loads.Add(1) {
		case 1: // Accept the baseline.
		case 2:
			cancel()
			http.Error(w, "probe interrupted", http.StatusServiceUnavailable)
		case 3:
			if string(body) != previous {
				t.Error("rollback did not send the original config")
			}
			http.Error(w, "restore unavailable", http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	np := &nodePush{
		built:    []caddyapi.Route{{ID: "1", WAFEnabled: true, WAFDirectives: "SecRuleRemoveById 942100"}},
		routeIDs: []int64{1},
		settings: caddyapi.NodeSettings{WAFModuleAvailable: true},
	}
	_, err := (&Service{}).isolateWAFFailure(ctx, 1, caddyapi.New(srv.URL), np, caddyapi.ErrConfigRejected)
	if loads.Load() != 3 || err == nil || !strings.Contains(err.Error(), "restore unavailable") {
		t.Fatalf("expected failed rollback after canceled probe, loads=%d, err=%v", loads.Load(), err)
	}
}

func TestWAFIsolationRequiresValidSnapshot(t *testing.T) {
	db := newPushTestDB(t)
	var loads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/load" {
			loads.Add(1)
			http.Error(w, "config refused", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, `{"apps":`)
	}))
	defer srv.Close()
	nodeID := seedNodeAndRoute(t, db, srv.URL, "good.example")
	if _, err := db.Exec("UPDATE routes SET waf_enabled = 1, waf_directives = 'SecRuleRemoveById 942100'"); err != nil {
		t.Fatal(err)
	}
	svc := &Service{DB: db, Logger: slog.Default(), WAFModuleAvailable: true}
	if err := svc.pushNodeConfig(t.Context(), nodeID); err == nil || !strings.Contains(err.Error(), "snapshot") {
		t.Fatalf("expected snapshot error, got %v", err)
	}
	if loads.Load() != 1 {
		t.Fatal("attempted baseline without a restorable config")
	}
}

// An unreachable or otherwise broken node must still fail loudly: only a
// config rejection may be blamed on a route.
func TestPushNodeConfig_NonWAFFailureStillFails(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	var loads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/load" {
			loads.Add(1)
			http.Error(w, "retry in 400 ms", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("null"))
	}))
	defer srv.Close()
	nodeID := seedNodeAndRoute(t, db, srv.URL, "good.example")
	if _, err := db.Exec(`UPDATE routes SET waf_enabled = 1, waf_directives = 'SecRuleRemoveById 942100'`); err != nil {
		t.Fatalf("seed directives: %v", err)
	}
	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), WAFModuleAvailable: true}
	if err := svc.pushNodeConfig(ctx, nodeID); err == nil {
		t.Fatal("a node-side failure that is not a config rejection must surface")
	}
	if loads.Load() != 1 {
		t.Fatal("unexpected WAF probe after a server error")
	}
}
