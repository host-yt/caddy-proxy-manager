package routes

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

type pendingRow struct {
	seq, pushed, attempts int64
	lastErr               sql.NullString
	next                  time.Time
}

func readPending(t *testing.T, db *sql.DB, nodeID int64) (pendingRow, bool) {
	t.Helper()
	var r pendingRow
	err := db.QueryRow(`SELECT seq, pushed_seq, attempts, last_error, next_attempt_at FROM node_push_pending WHERE node_id = ?`, nodeID).
		Scan(&r.seq, &r.pushed, &r.attempts, &r.lastErr, &r.next)
	if err == sql.ErrNoRows {
		return r, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return r, r.seq > r.pushed
}

// makeDue skips the grace period that keeps the drain off the fast path.
func makeDue(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec(`UPDATE node_push_pending SET next_attempt_at = ?`, time.Now().UTC().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
}

func outboxSvc(db *sql.DB) *Service {
	// An hour-long debounce stands in for a crash: the in-memory push never fires.
	return &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), PushDebounceMs: 3600_000}
}

func countingNode(t *testing.T, status int) (*httptest.Server, *atomic.Int32) {
	var loads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/load" {
			loads.Add(1)
			if status != http.StatusOK {
				http.Error(w, "loading config: boom", status)
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &loads
}

// Commit, then "crash" before the push: the marker survives and the next
// leader's drain delivers it.
func TestOutbox_CrashThenDrain(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	srv, loads := countingNode(t, http.StatusOK)
	nodeID := seedNodeAndRoute(t, db, srv.URL, "crash.example")

	if err := outboxSvc(db).SuspendService(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, ok := readPending(t, db, nodeID); !ok {
		t.Fatal("no marker after committed change")
	}
	if loads.Load() != 0 {
		t.Fatal("pushed before crash")
	}

	restarted := outboxSvc(db)
	restarted.DrainPendingPushes(ctx)
	if loads.Load() != 0 {
		t.Fatal("fresh marker drained inside the fast-path grace window")
	}
	makeDue(t, db)
	// A migration must defer even a due marker and a stale incremental writer.
	if _, err := db.Exec("UPDATE caddy_nodes SET is_draining=1 WHERE id=?", nodeID); err != nil {
		t.Fatal(err)
	}
	restarted.PushAll(ctx)
	restarted.ReconcileDrift(ctx)
	restarted.DrainPendingPushes(ctx)
	restarted.IncrementalPush = true
	if err := restarted.pushRouteIncremental(ctx, nodeID, 1, routeUpsert); !errors.Is(err, errPublishBusy) {
		t.Fatalf("incremental push during migration: %v", err)
	}
	if err := restarted.pushNodeConfig(WithMigrationSource(ctx, nodeID+1), nodeID); !errors.Is(err, errPublishBusy) {
		t.Fatalf("another migration bypassed the source guard: %v", err)
	}
	if _, pending := readPending(t, db, nodeID); !pending || loads.Load() != 0 {
		t.Fatalf("during handoff: pending=%v loads=%d", pending, loads.Load())
	}
	if _, err := db.Exec("UPDATE caddy_nodes SET is_draining=0 WHERE id=?", nodeID); err != nil {
		t.Fatal(err)
	}
	restarted.DrainPendingPushes(ctx)
	if loads.Load() != 1 {
		t.Fatalf("loads after drain = %d, want 1", loads.Load())
	}
	done, ok := readPending(t, db, nodeID)
	if ok {
		t.Fatal("marker still pending after successful push")
	}

	restarted.ReconcileDrift(ctx)
	if loads.Load() != 2 {
		t.Fatal("drift reconciliation did not resume")
	}
	// The row is kept, so seq keeps climbing instead of restarting.
	restarted.SchedulePush(nodeID)
	if r, ok := readPending(t, db, nodeID); !ok || r.seq != done.seq+1 {
		t.Fatalf("re-request: pending=%v seq=%d, want %d", ok, r.seq, done.seq+1)
	}
}

func TestOutbox_DuplicateRequestsCoalesce(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	srv, loads := countingNode(t, http.StatusOK)
	nodeID := seedNodeAndRoute(t, db, srv.URL, "dup.example")
	svc := outboxSvc(db)

	svc.SchedulePush(nodeID)
	first, _ := readPending(t, db, nodeID)
	svc.SchedulePush(nodeID)
	if err := svc.markPushPending(ctx, db, nodeID, 0, nodeID); err != nil { // deduped
		t.Fatal(err)
	}
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM node_push_pending`).Scan(&n)
	if r, _ := readPending(t, db, nodeID); n != 1 || r.seq != first.seq+2 {
		t.Fatalf("rows=%d seq=%d first=%d", n, r.seq, first.seq)
	}
	makeDue(t, db)
	svc.DrainPendingPushes(ctx)
	if loads.Load() != 1 {
		t.Fatalf("loads = %d, want 1", loads.Load())
	}
}

// A request that lands while a push is in flight is newer than its snapshot,
// so the push must not settle it on that snapshot: either the marker stays
// pending, or the push saw the newer seq and loaded a fresh snapshot.
func TestOutbox_NewerRequestSurvivesInflightPush(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	hit, release := make(chan struct{}), make(chan struct{})
	var loadCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/load" {
			loadCount.Add(1)
			select {
			case hit <- struct{}{}:
				<-release
			default:
			}
		}
	}))
	defer srv.Close()
	nodeID := seedNodeAndRoute(t, db, srv.URL, "inflight.example")
	svc := outboxSvc(db)
	svc.SchedulePush(nodeID)

	done := make(chan error, 1)
	go func() { done <- svc.Resync(ctx, nodeID) }()
	<-hit
	if err := svc.markPushPending(ctx, db, nodeID); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, ok := readPending(t, db, nodeID); !ok && loadCount.Load() < 2 {
		t.Fatal("newer request settled by the older push")
	}
}

func TestOutbox_CancelledPushBeforeSnapshotDoesNotOpenConnection(t *testing.T) {
	// sql.Open is lazy. A detached query here could take a SQLite read
	// lock while the next service lifecycle transaction is committing.
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := outboxSvc(db).pushNodeConfig(cancelledCtx(), 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("push error = %v, want context.Canceled", err)
	}
	if got := db.Stats().OpenConnections; got != 0 {
		t.Fatalf("cancelled push opened %d connections, want 0", got)
	}
}

func TestOutbox_ExpiredPushBacksOffOnlyItsSnapshot(t *testing.T) {
	db := newPushTestDB(t)
	id := seedNodeAndRoute(t, db, "http://127.0.0.1:1", "timeout.example")
	svc := outboxSvc(db)
	svc.SchedulePush(id)
	seq := svc.pendingSeq(t.Context(), id)
	ctx, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	svc.settlePending(ctx, id, seq, ctx.Err())
	r, ok := readPending(t, db, id)
	if !ok || r.attempts != 1 || r.lastErr.String != ctx.Err().Error() || !r.next.After(time.Now()) {
		t.Fatalf("expired push: %+v", r)
	}
	svc.SchedulePush(id)
	next, _ := readPending(t, db, id)
	svc.settlePending(t.Context(), id, seq, ctx.Err())
	if got, _ := readPending(t, db, id); got != next {
		t.Fatalf("late failure changed newer marker: %+v", got)
	}
}

func TestOutbox_NodeSideOwnershipRetry(t *testing.T) {
	db := newPushTestDB(t)
	ctx := t.Context()
	srv, loads := countingNode(t, http.StatusOK)
	node := seedNodeAndRoute(t, db, srv.URL, "app.example")
	// Keep the subnet reserved while allowing node-side DNS without forced pinning.
	if _, err := db.Exec("UPDATE caddy_nodes SET tunnel_enabled=0, tunnel_subnet='100.96.0.0/16'"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE routes SET backend_resolve_node_side=1, backend_ip_override='app.internal'"); err != nil {
		t.Fatal(err)
	}
	var route int64
	if err := db.QueryRow("SELECT id FROM routes WHERE caddy_node_id=?", node).Scan(&route); err != nil {
		t.Fatal(err)
	}
	prev := tunnelLookup
	t.Cleanup(func() { tunnelLookup = prev })
	tunnelLookup = func(context.Context, string) ([]netip.Addr, error) { return nil, errPinBudget }
	svc := outboxSvc(db)
	if r, ok, err := svc.buildOneRoute(ctx, node, route); err != nil || !ok || !r.TargetRejected {
		t.Fatalf("interrupted ownership check: ok=%v rejected=%v err=%v", ok, r.TargetRejected, err)
	}
	if _, pending := readPending(t, db, node); !pending {
		t.Fatal("incremental build lost the ownership retry")
	}
	if err := svc.pushNodeConfig(ctx, node); err != nil {
		t.Fatal(err)
	}
	if marker, pending := readPending(t, db, node); !pending || marker.lastErr.String != errPinBudget.Error() {
		t.Fatalf("partial load lost the ownership retry: %+v", marker)
	}
	tunnelLookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	}
	makeDue(t, db)
	svc.DrainPendingPushes(ctx)
	if marker, pending := readPending(t, db, node); pending || loads.Load() != 2 {
		t.Fatalf("complete load failed to settle retry: %+v loads=%d", marker, loads.Load())
	}

	// A later refresh into the reserved subnet must still be rejected.
	tunnelLookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("100.96.0.5")}, nil
	}
	if r, ok, err := svc.buildOneRoute(ctx, node, route); err != nil || !ok || !r.TargetRejected {
		t.Fatalf("reserved address after retry: ok=%v rejected=%v err=%v", ok, r.TargetRejected, err)
	}
	if _, pending := readPending(t, db, node); pending {
		t.Fatal("completed ownership rejection scheduled a DNS retry")
	}
}

func TestOutbox_UnfinishedPinsAfterSuccessfulLoad(t *testing.T) {
	db := newPushTestDB(t)
	ctx := t.Context()
	srv, loads := countingNode(t, http.StatusOK)
	id := seedNodeAndRoute(t, db, srv.URL, "pins.example")
	svc := outboxSvc(db)
	np, err := svc.buildNodePush(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	np.pinRetryErr = errPinBudget
	// A boot push can have no marker. Each partial load must acknowledge
	// its own snapshot and keep backoff across retry generations.
	for attempt := int64(1); attempt <= 2; attempt++ {
		if err := svc.loadNodeConfig(ctx, id, np); err != nil {
			t.Fatal(err)
		}
		r, pending := readPending(t, db, id)
		if !pending || r.seq != attempt || r.pushed != attempt-1 || np.pendingSeq != r.seq || r.attempts != attempt ||
			r.lastErr.String != errPinBudget.Error() || !r.next.After(time.Now()) {
			t.Fatalf("partial load %d: pending=%v marker=%+v", attempt, pending, r)
		}
	}
	svc.DrainPendingPushes(ctx)
	if loads.Load() != 2 {
		t.Fatal("retry ignored backoff")
	}
	makeDue(t, db)
	svc.DrainPendingPushes(ctx)
	if r, pending := readPending(t, db, id); pending || r.attempts != 0 || loads.Load() != 3 {
		t.Fatalf("complete load did not settle retry: %+v", r)
	}

	// A drift push can find an already-settled marker. Reopen just that
	// generation and leave any request made during the build untouched.
	if seq := svc.retainPinRetry(ctx, id, 2, errPinBudget); seq != 3 {
		t.Fatalf("retry sequence after drift = %d", seq)
	}
	if err := svc.markPushPending(ctx, db, id); err != nil {
		t.Fatal(err)
	}
	newer, _ := readPending(t, db, id)
	if seq := svc.retainPinRetry(ctx, id, 3, errPinBudget); seq != 3 {
		t.Fatalf("retry claimed newer sequence %d", seq)
	}
	newer.pushed = 3 // Only the loaded generation may be acknowledged.
	if got, pending := readPending(t, db, id); !pending || got != newer {
		t.Fatalf("retry changed newer marker: %+v", got)
	}
}

func TestOutbox_FailureBacksOff(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	srv, loads := countingNode(t, http.StatusBadRequest)
	nodeID := seedNodeAndRoute(t, db, srv.URL, "fail.example")
	svc := outboxSvc(db)
	svc.SchedulePush(nodeID)
	makeDue(t, db)

	svc.DrainPendingPushes(ctx)
	r, ok := readPending(t, db, nodeID)
	if !ok || r.attempts != 1 || !r.lastErr.Valid || !r.next.After(time.Now().Add(20*time.Second)) {
		t.Fatalf("after failure: ok=%v %+v", ok, r)
	}
	svc.DrainPendingPushes(ctx) // not due yet
	if loads.Load() != 1 {
		t.Fatalf("loads = %d, want 1 (backoff ignored)", loads.Load())
	}
	st, _ := svc.NodeApplyStates(ctx, []int64{1})
	if len(st[1]) != 1 || st[1][0].Attempts != 1 {
		t.Fatalf("attempts not visible: %+v", st[1])
	}

	// Due again: the second failure doubles the delay.
	makeDue(t, db)
	svc.DrainPendingPushes(ctx)
	r, _ = readPending(t, db, nodeID)
	if r.attempts != 2 || !r.next.After(time.Now().Add(50*time.Second)) {
		t.Fatalf("second failure: %+v", r)
	}
}

func TestOutbox_FollowerDoesNotDrain(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	srv, loads := countingNode(t, http.StatusOK)
	nodeID := seedNodeAndRoute(t, db, srv.URL, "follower.example")
	svc := outboxSvc(db)
	svc.IsLeader = func() bool { return false }
	svc.SchedulePush(nodeID)
	makeDue(t, db)

	svc.DrainPendingPushes(ctx)
	if loads.Load() != 0 {
		t.Fatal("follower drained")
	}
	if _, ok := readPending(t, db, nodeID); !ok {
		t.Fatal("follower touched the marker")
	}
}

// A snapshot that cannot even be built must back off too, not be rebuilt by
// every drain tick.
func TestOutbox_BuildErrorBacksOff(t *testing.T) {
	db := newPushTestDB(t)
	ctx := context.Background()
	srv, loads := countingNode(t, http.StatusOK)
	nodeID := seedNodeAndRoute(t, db, srv.URL, "build.example")
	svc := outboxSvc(db)
	svc.SchedulePush(nodeID)
	makeDue(t, db)
	if _, err := db.Exec(`ALTER TABLE routes RENAME TO routes_gone`); err != nil {
		t.Fatal(err)
	}

	svc.DrainPendingPushes(ctx)
	r, ok := readPending(t, db, nodeID)
	if !ok || r.attempts != 1 || !r.lastErr.Valid || !r.next.After(time.Now().Add(20*time.Second)) {
		t.Fatalf("after build error: ok=%v %+v", ok, r)
	}
	if loads.Load() != 0 {
		t.Fatal("loaded despite build error")
	}
}
