package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/wireguard"
)

// migrateFixture builds a group with a source holding nRoutes routes and
// peers with the given free slots. Seed on one connection with FK checks off.
func migrateFixture(t *testing.T, nRoutes int, free ...int) (*sql.DB, int64, int64, []int64) {
	t.Helper()
	db := openTestDBHandlers(t)
	db.SetMaxOpenConns(1)
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, "SET FOREIGN_KEY_CHECKS=0"); err != nil {
		t.Fatal(err)
	}
	sfx := time.Now().UnixNano()
	res, err := db.ExecContext(ctx, "INSERT INTO node_groups (name) VALUES (?)", fmt.Sprintf("mig_%d", sfx))
	if err != nil {
		t.Fatal(err)
	}
	gid, _ := res.LastInsertId()
	node := func(name string, max, cur int) int64 {
		res, err := db.ExecContext(ctx,
			`INSERT INTO caddy_nodes (name, api_url, node_group_id, max_routes, current_routes, is_enabled, approved_at, health_status)
			 VALUES (?, 'http://10.1.1.1:2021', ?, ?, ?, 1, NOW(), 'healthy')`,
			fmt.Sprintf("mig_%s_%d", name, sfx), gid, max, cur)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	src := node("src", 100, nRoutes)
	var peers []int64
	for i, f := range free {
		peers = append(peers, node(fmt.Sprint("p", i), 10, 10-f))
	}
	for i := 0; i < nRoutes; i++ {
		if _, err := db.ExecContext(ctx,
			"INSERT INTO routes (service_id, caddy_node_id, domain, upstream_port) VALUES (999999, ?, ?, 80)",
			src, fmt.Sprintf("mig%d-%d.example.test", sfx, i)); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, "DELETE FROM routes WHERE domain LIKE ?", fmt.Sprintf("mig%d-%%", sfx))
		_, _ = db.ExecContext(ctx, "DELETE FROM caddy_nodes WHERE node_group_id = ?", gid)
		_, _ = db.ExecContext(ctx, "DELETE FROM node_groups WHERE id = ?", gid)
		db.Close()
	})
	db.SetMaxOpenConns(2) // One session holds the migration lock during route queries.
	return db, gid, src, peers
}

func nodeLoad(t *testing.T, db *sql.DB, id int64) (routesOn, counter int) {
	t.Helper()
	ctx := context.Background()
	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM routes WHERE caddy_node_id = ?", id).Scan(&routesOn)
	_ = db.QueryRowContext(ctx, "SELECT current_routes FROM caddy_nodes WHERE id = ?", id).Scan(&counter)
	return
}

// Routes spread over peers by free capacity; nobody exceeds max_routes.
func TestMigrateNodeRoutesSpreadsByCapacity(t *testing.T) {
	db, gid, src, peers := migrateFixture(t, 4, 1, 3)
	h := &AdminHandlers{Logger: slog.Default(), ResyncNode: func(ctx context.Context, _ int64) error {
		if _, _, err := (&AdminHandlers{}).migrateNodeRoutes(ctx, db, src, gid, forceDecommissionNode); !errors.Is(err, routes.ErrMigrationBusy) {
			t.Fatalf("concurrent force decommission across MySQL sessions: %v", err)
		}
		return nil
	}}
	moved, dests, err := h.migrateNodeRoutes(t.Context(), db, src, gid, decommissionNode)
	if err != nil || moved != 4 || len(dests) != 2 {
		t.Fatalf("moved=%d dests=%v err=%v", moved, dests, err)
	}
	a, ac := nodeLoad(t, db, peers[0])
	b, bc := nodeLoad(t, db, peers[1])
	if a+b != 4 || ac > 10 || bc > 10 {
		t.Fatalf("peer loads: %d/%d counter, %d/%d counter", a, ac, b, bc)
	}
}

// Not enough room anywhere: nothing moves.
func TestMigrateNodeRoutesRefusesOverfill(t *testing.T) {
	db, gid, src, _ := migrateFixture(t, 4, 1, 1)
	h := &AdminHandlers{Logger: slog.Default()}
	if _, _, err := h.migrateNodeRoutes(context.Background(), db, src, gid, decommissionNode); err == nil {
		t.Fatal("expected capacity error")
	}
	if n, c := nodeLoad(t, db, src); n != 4 || c != 4 {
		t.Fatalf("source changed: routes=%d counter=%d", n, c)
	}
}

func TestRollbackGroupsCounterWrites(t *testing.T) {
	db := mtlsTLSEditDB(t)
	packageExec(t, db, "UPDATE caddy_nodes SET current_routes=2")
	packageExec(t, db, "INSERT INTO caddy_nodes (id,name,api_url,node_group_id,current_routes) VALUES (2,'source','http://127.0.0.1:2',1,0)")
	packageExec(t, db, "INSERT INTO routes (id,service_id,caddy_node_id,domain,upstream_port) VALUES (8,1,1,'other.example',10002)")
	packageExec(t, db, "CREATE TABLE writes (node_id INTEGER, remaining INTEGER)")
	packageExec(t, db, `CREATE TRIGGER record_counter AFTER UPDATE OF current_routes ON caddy_nodes
		BEGIN INSERT INTO writes VALUES (NEW.id, NEW.current_routes); END`)
	moves := []nodeMove{{route: 7, dest: 1, anchor: true}, {route: 8, dest: 1, anchor: true}, {route: 9, dest: 1, anchor: true}}
	if err := applyNodeMoves(t.Context(), db, 2, moves, nil); err != nil {
		t.Fatal(err)
	}
	var writes string
	if err := db.QueryRow("SELECT group_concat(node_id || ':' || remaining) FROM (SELECT * FROM writes ORDER BY rowid)").Scan(&writes); err != nil || writes != "1:0,2:2" {
		t.Fatalf("rollback writes=%q err=%v", writes, err)
	}
}

func TestRollbackRestoresSourceAfterLastRouteDeleted(t *testing.T) {
	db := handoffDB(t)
	packageExec(t, db, "DELETE FROM routes WHERE id=7")
	const targets = `{"moved":1,"destinations":[2]}`
	packageExec(t, db, `UPDATE caddy_nodes SET current_routes=0, is_draining=1,
		migration_phase='rollback', migration_targets=? WHERE id=1`, targets)
	moves := []nodeMove{{route: 7, dest: 2, anchor: true}}
	if err := applyNodeMoves(t.Context(), db, 1, moves, nil); err != nil {
		t.Fatal(err)
	}
	var saved string
	if err := db.QueryRow(`SELECT migration_targets FROM caddy_nodes
		WHERE id=1 AND current_routes=0 AND migration_phase='restore'`).Scan(&saved); err != nil || saved != targets {
		t.Fatalf("restore targets=%q err=%v", saved, err)
	}
}

// A failed destination push rolls every assignment and counter back.
func TestMigrateNodeRoutesRollsBackOnPushFailure(t *testing.T) {
	db, gid, src, peers := migrateFixture(t, 4, 2, 3)
	calls := map[int64]int{}
	h := &AdminHandlers{Logger: slog.Default(), ResyncNode: func(_ context.Context, id int64) error {
		calls[id]++
		if id == peers[0] && calls[id] == 1 { // pushed second, after peers[1]
			return errors.New("boom")
		}
		return nil
	}}
	if _, _, err := h.migrateNodeRoutes(context.Background(), db, src, gid, decommissionNode); err == nil {
		t.Fatal("expected push error")
	}
	if n, c := nodeLoad(t, db, src); n != 4 || c != 4 {
		t.Fatalf("source not restored: routes=%d counter=%d", n, c)
	}
	for i, want := range []int{8, 7} {
		if n, c := nodeLoad(t, db, peers[i]); n != 0 || c != want {
			t.Fatalf("peer %d not restored: routes=%d counter=%d", i, n, c)
		}
	}
	// The failed destination may have applied its /load; it is re-synced too.
	if calls[src] != 1 || calls[peers[0]] != 2 || calls[peers[1]] != 2 {
		t.Fatalf("rollback re-sync calls = %v, want source once and peers twice", calls)
	}
}

// Decommission keeps the node row (and its credential) when clearing fails,
// unless the operator explicitly forces it.
func TestNodesDecommissionRequiresCleanup(t *testing.T) {
	db, _, src, _ := migrateFixture(t, 0)
	if _, err := db.Exec("UPDATE caddy_nodes SET api_url = 'http://127.0.0.1:1' WHERE id = ?", src); err != nil {
		t.Fatal(err)
	}
	h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default(), Routes: &routes.Service{}}
	post := func(form url.Values) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", fmt.Sprint(src))
		h.NodesDecommission(httptest.NewRecorder(), req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx)))
	}
	exists := func() bool {
		var n int
		_ = db.QueryRow("SELECT COUNT(*) FROM caddy_nodes WHERE id = ?", src).Scan(&n)
		return n == 1
	}
	post(url.Values{})
	if !exists() {
		t.Fatal("node deleted although its config could not be cleared")
	}
	post(url.Values{"force": {"1"}})
	if exists() {
		t.Fatal("force decommission did not delete the node")
	}
}

func handoffDB(t *testing.T) *sql.DB {
	t.Helper()
	db := mtlsTLSEditDB(t)
	packageExec(t, db, "UPDATE caddy_nodes SET wg_ip='10.66.0.2', wg_public_key='source-key' WHERE id=1")
	packageExec(t, db, `INSERT INTO caddy_nodes (id,name,api_url,node_group_id,is_enabled,approved_at,health_status,max_routes)
		VALUES (2,'peer','http://127.0.0.1:2',1,1,CURRENT_TIMESTAMP,'healthy',1)`)
	return db
}

func TestMigrationRecoversInterruptedPhases(t *testing.T) {
	for _, phase := range []string{"planning", "handoff", "rollback", "restore"} {
		t.Run(phase, func(t *testing.T) {
			db, ctx := handoffDB(t), t.Context()
			// Stop at the boundary, including the deferred cleanup a crash would skip.
			if phase != "restore" {
				packageExec(t, db, fmt.Sprintf(`CREATE TRIGGER interrupt BEFORE UPDATE OF migration_phase ON caddy_nodes
					WHEN OLD.migration_phase='%s' BEGIN SELECT RAISE(ABORT, 'interrupted'); END`, phase))
			}
			var pushed []int64
			svc := &routes.Service{DB: db, Logger: slog.Default()}
			offline := &AdminHandlers{Routes: svc, ResyncNode: func(ctx context.Context, id int64) error {
				pushed = append(pushed, id)
				if len(pushed) == 1 && (id != 2 || countRows(t, db, "SELECT COUNT(*) FROM routes WHERE caddy_node_id=1") != 0 || !strings.Contains(fmt.Sprint(svc.Resync(ctx, 1)), "publish lock busy")) {
					t.Fatal("expected committed handoff with source publishes blocked")
				}
				if phase == "restore" && id == 2 {
					return nil // destination live, then empty source /load and its restore time out
				}
				return context.DeadlineExceeded
			}}
			if _, _, err := offline.migrateNodeRoutes(ctx, db, 1, 1, drainNode); err == nil {
				t.Fatal("expected interruption")
			}
			packageExec(t, db, "DROP TRIGGER IF EXISTS interrupt")
			var saved string
			if err := db.QueryRow("SELECT migration_phase FROM caddy_nodes WHERE id=1 AND is_draining=1").Scan(&saved); err != nil || saved != phase {
				t.Fatalf("phase=%q err=%v", saved, err)
			}
			want := "[2 1]"
			switch phase {
			case "restore":
				if fmt.Sprint(pushed) != "[2 1 1]" || !strings.Contains(fmt.Sprint(svc.Resync(ctx, 2)), "publish lock busy") {
					t.Fatalf("destination cleared before source recovery: %v", pushed)
				}
				want = "[1 2 2 1]" // restore, clean up, then retry drain
			case "handoff", "rollback":
				if _, _, err := offline.migrateNodeRoutes(ctx, db, 1, 1, forceDecommissionNode); err == nil {
					t.Fatal("force skipped failed replay")
				}
			}
			if phase != "planning" {
				if _, _, err := offline.migrateNodeRoutes(ctx, db, 2, 1, forceDecommissionNode); !errors.Is(err, errMigrationPending) {
					t.Fatalf("force removed pending target: %v", err)
				}
				if _, err := lockNodeDeletion(ctx, db, 2); !errors.Is(err, errMigrationPending) {
					t.Fatalf("delete pending target: %v", err)
				}
			}
			pushed = nil
			restarted := &AdminHandlers{ResyncNode: func(ctx context.Context, id int64) error {
				assertManagementPeer(t, db)
				if _, _, err := offline.migrateNodeRoutes(ctx, db, 1, 1, decommissionNode); !errors.Is(err, routes.ErrMigrationBusy) {
					t.Fatalf("unlocked recovery: %v", err)
				}
				pushed = append(pushed, id)
				return nil
			}}
			moved, dests, err := restarted.migrateNodeRoutes(ctx, db, 1, 1, drainNode)
			if err != nil || moved != 1 || fmt.Sprint(dests) != "[2]" || fmt.Sprint(pushed) != want {
				t.Fatalf("moved=%d destinations=%v pushes=%v err=%v", moved, dests, pushed, err)
			}
			if n, slots := nodeLoad(t, db, 2); n != 1 || slots != 1 || countRows(t, db, `SELECT COUNT(*) FROM caddy_nodes
				WHERE id=1 AND is_enabled=0 AND is_draining=0 AND migration_phase IS NULL AND migration_targets IS NULL AND current_routes=0`) != 1 {
				t.Fatalf("incomplete recovery: routes=%d slots=%d", n, slots)
			}
		})
	}
}

func TestMigrationPreconditions(t *testing.T) {
	db, ctx := handoffDB(t), t.Context()
	h := &AdminHandlers{}
	if _, _, err := h.migrateNodeRoutes(ctx, db, 1, 1, forceDecommissionNode); err == nil || !strings.Contains(err.Error(), "resync unavailable") {
		t.Fatalf("unwired force-decommission: %v", err)
	}
	h.ResyncNode = func(context.Context, int64) error { return nil }
	packageExec(t, db, "UPDATE caddy_nodes SET is_draining=1 WHERE id=1")
	if _, _, err := h.migrateNodeRoutes(ctx, db, 1, 1, forceDecommissionNode); err == nil || !strings.Contains(err.Error(), "cannot retry cleanup") {
		t.Fatalf("cleanup moved remaining routes: %v", err)
	}
	assertManagementPeer(t, db)
	packageExec(t, db, "UPDATE caddy_nodes SET is_draining=0 WHERE id=1")
	packageExec(t, db, "INSERT INTO stream_routes (service_id,caddy_node_id,protocol,listen_port,upstream_port) VALUES (1,1,'tcp',15000,9000)")
	for _, mode := range []nodeMigrationMode{drainNode, decommissionNode, forceDecommissionNode} {
		if _, _, err := h.migrateNodeRoutes(ctx, db, 1, 1, mode); !errors.Is(err, errNodeHasRoutes) {
			t.Fatalf("migration mode %d with stream: %v", mode, err)
		}
	}
	packageExec(t, db, "DELETE FROM stream_routes")
	packageExec(t, db, "DELETE FROM routes")
	for i, sync := range []func(context.Context, int64) error{nil, func(context.Context, int64) error { return context.DeadlineExceeded }, h.ResyncNode} {
		h.ResyncNode = sync
		_, _, err := h.migrateNodeRoutes(ctx, db, 1, 1, drainNode)
		if enabled := countRows(t, db, "SELECT is_enabled FROM caddy_nodes WHERE id=1 AND is_draining=0"); (err == nil) != (i == 2) || (enabled == 1) != (err != nil) {
			t.Fatalf("empty drain: enabled=%d err=%v", enabled, err)
		}
	}
}

func TestDecommissionKeepsManagementPeerThroughCleanupRetry(t *testing.T) {
	db := mtlsTLSEditDB(t)
	if _, err := db.Exec("DELETE FROM routes WHERE caddy_node_id = 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER require_draining BEFORE DELETE ON caddy_nodes
		WHEN OLD.is_draining <> 1 OR OLD.is_enabled <> 1 BEGIN SELECT RAISE(ABORT, 'node still eligible'); END`); err != nil {
		t.Fatal(err)
	}
	var clears atomic.Int32
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/load" {
			http.NotFound(w, r)
			return
		}
		assertManagementPeer(t, db)
		if _, _, err := (&AdminHandlers{}).migrateNodeRoutes(r.Context(), db, 1, 1, forceDecommissionNode); !errors.Is(err, routes.ErrMigrationBusy) {
			t.Errorf("concurrent cleanup: %v", err)
		}
		if clears.Add(1) == 1 {
			http.Error(w, "offline", http.StatusServiceUnavailable)
		}
	}))
	defer node.Close()
	if _, err := db.Exec("UPDATE caddy_nodes SET api_url=?, wg_ip='10.66.0.2', wg_public_key='source-key' WHERE id=1", node.URL); err != nil {
		t.Fatal(err)
	}
	h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default(), Routes: &routes.Service{DB: db}}
	post := func() {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", "1")
		h.NodesDecommission(httptest.NewRecorder(), req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx)))
	}
	post()
	var phase string
	if err := db.QueryRow("SELECT migration_phase FROM caddy_nodes WHERE id=1").Scan(&phase); err != nil || phase != "cleanup" {
		t.Fatalf("after failed clear: phase=%q err=%v", phase, err)
	}
	h.ResyncNode = func(context.Context, int64) error { return nil }
	if _, _, err := h.migrateNodeRoutes(t.Context(), db, 1, 1, drainNode); err == nil {
		t.Fatal("drain took over pending cleanup")
	}
	assertManagementPeer(t, db)
	post()
	var enabled bool
	if err := db.QueryRow("SELECT is_enabled FROM caddy_nodes WHERE id=1").Scan(&enabled); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected deletion after cleanup retry, got %v", err)
	}
}

func assertManagementPeer(t *testing.T, db *sql.DB) {
	t.Helper()
	var draining bool
	if err := db.QueryRow("SELECT is_draining FROM caddy_nodes WHERE id=1").Scan(&draining); err != nil || !draining {
		t.Errorf("source still eligible: draining=%v err=%v", draining, err)
	}
	cp := wireguard.ControlPlane{PrivateKey: "private", PublicKey: "public", ControlIP: "10.66.0.1", Subnet: "10.66.0.0/24"}
	conf, err := (&wireguard.ConfigWriter{}).Render(t.Context(), db, cp)
	if err != nil || !strings.Contains(conf, "source-key") {
		t.Errorf("source management peer missing during migration: %v", err)
	}
}

// fanoutFixture: r1 anchored on src with src+p1 assigned, r2 anchored on p0
// with p0+src assigned. p1 is less loaded, so it sorts first.
func fanoutFixture(t *testing.T) (db *sql.DB, gid, src int64, peers []int64, r1, r2 int64) {
	t.Helper()
	db, gid, src, peers = migrateFixture(t, 1, 5, 7)
	ctx := context.Background()
	var dom string
	if err := db.QueryRowContext(ctx, "SELECT id, domain FROM routes WHERE caddy_node_id = ?", src).Scan(&r1, &dom); err != nil {
		t.Fatal(err)
	}
	res, err := db.ExecContext(ctx,
		"INSERT INTO routes (service_id, caddy_node_id, domain, upstream_port) VALUES (999999, ?, ?, 80)", peers[0], dom+"x")
	if err != nil {
		t.Fatal(err)
	}
	r2, _ = res.LastInsertId()
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, "DELETE FROM route_node_assignments WHERE route_id IN (?, ?)", r1, r2)
	})
	for _, s := range []string{
		fmt.Sprintf("INSERT INTO route_node_assignments (route_id, node_id) VALUES (%d,%d),(%d,%d),(%d,%d),(%d,%d)",
			r1, src, r1, peers[1], r2, peers[0], r2, src),
		fmt.Sprintf("UPDATE caddy_nodes SET current_routes = current_routes + 1 WHERE id IN (%d,%d,%d)", src, peers[0], peers[1]),
	} {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	return
}

// fanoutState renders anchors, assignments and counters for comparison.
func fanoutState(t *testing.T, db *sql.DB, src int64, peers []int64, r1, r2 int64) string {
	t.Helper()
	name := map[int64]string{src: "src", peers[0]: "p0", peers[1]: "p1"}
	var b strings.Builder
	for i, r := range []int64{r1, r2} {
		var anchor int64
		_ = db.QueryRow("SELECT caddy_node_id FROM routes WHERE id = ?", r).Scan(&anchor)
		fmt.Fprintf(&b, "r%d@%s[", i+1, name[anchor])
		rows, err := db.Query("SELECT node_id FROM route_node_assignments WHERE route_id = ? ORDER BY node_id", r)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var n int64
			_ = rows.Scan(&n)
			b.WriteString(" " + name[n])
		}
		rows.Close()
		b.WriteString("] ")
	}
	for _, n := range []int64{src, peers[0], peers[1]} {
		_, c := nodeLoad(t, db, n)
		fmt.Fprintf(&b, "%s=%d ", name[n], c)
	}
	return b.String()
}

// Fan-out memberships leave the source for a node not already serving the
// route; counters move once per membership; a drain re-syncs the source.
func TestMigrateNodeRoutesMovesFanOutAssignments(t *testing.T) {
	db, gid, src, peers, r1, r2 := fanoutFixture(t)
	calls := map[int64]int{}
	h := &AdminHandlers{Logger: slog.Default(), ResyncNode: func(_ context.Context, id int64) error { calls[id]++; return nil }}
	moved, _, err := h.migrateNodeRoutes(context.Background(), db, src, gid, drainNode)
	if err != nil || moved != 2 {
		t.Fatalf("moved=%d err=%v", moved, err)
	}
	if got, want := fanoutState(t, db, src, peers, r1, r2), "r1@p0[ p0 p1] r2@p0[ p0 p1] src=0 p0=7 p1=5 "; got != want {
		t.Fatalf("state:\n got %s\nwant %s", got, want)
	}
	if calls[src] != 1 || calls[peers[0]] != 1 || calls[peers[1]] != 1 {
		t.Fatalf("resync calls = %v, want source and both peers once", calls)
	}
}

// A failed source push rolls anchors, assignments and counters back and
// re-syncs every node touched.
func TestMigrateNodeRoutesRollsBackOnSourcePushFailure(t *testing.T) {
	db, gid, src, peers, r1, r2 := fanoutFixture(t)
	before := fanoutState(t, db, src, peers, r1, r2)
	calls := map[int64]int{}
	h := &AdminHandlers{Logger: slog.Default(), ResyncNode: func(_ context.Context, id int64) error {
		calls[id]++
		if id == src && calls[id] == 1 {
			return errors.New("boom")
		}
		return nil
	}}
	if _, _, err := h.migrateNodeRoutes(context.Background(), db, src, gid, drainNode); err == nil {
		t.Fatal("expected push error")
	}
	if after := fanoutState(t, db, src, peers, r1, r2); after != before {
		t.Fatalf("not restored:\n got %s\nwant %s", after, before)
	}
	if calls[src] != 2 || calls[peers[0]] != 2 || calls[peers[1]] != 2 {
		t.Fatalf("rollback re-sync calls = %v, want 2 each", calls)
	}
}

// A replica-only source whose route every peer already serves just drops its
// assignment: no capacity needed, no counter bump on the peer it hands off to.
func TestMigrateNodeRoutesDropsRedundantReplica(t *testing.T) {
	db, gid, src, peers, r1, r2 := fanoutFixture(t)
	for _, q := range []string{
		fmt.Sprintf("UPDATE routes SET caddy_node_id = %d WHERE id = %d", peers[1], r1), // r1 off the source
		fmt.Sprintf("DELETE FROM route_node_assignments WHERE route_id = %d AND node_id = %d", r1, src),
		fmt.Sprintf("INSERT INTO route_node_assignments (route_id, node_id) VALUES (%d, %d)", r2, peers[1]),
		fmt.Sprintf("UPDATE caddy_nodes SET max_routes = current_routes WHERE id IN (%d, %d)", peers[0], peers[1]), // no free slot
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_, p0 := nodeLoad(t, db, peers[0])
	_, p1 := nodeLoad(t, db, peers[1])
	h := &AdminHandlers{Logger: slog.Default(), ResyncNode: func(context.Context, int64) error { return nil }}
	moved, _, err := h.migrateNodeRoutes(context.Background(), db, src, gid, drainNode)
	if err != nil || moved != 1 {
		t.Fatalf("moved=%d err=%v", moved, err)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM route_node_assignments WHERE route_id = ? AND node_id = ?", r2, src).Scan(&n); err != nil || n != 0 {
		t.Fatalf("source replica kept: %d (%v)", n, err)
	}
	if _, c0 := nodeLoad(t, db, peers[0]); c0 != p0 {
		t.Fatalf("p0 counter %d -> %d on a shared handoff", p0, c0)
	}
	if _, c1 := nodeLoad(t, db, peers[1]); c1 != p1 {
		t.Fatalf("p1 counter %d -> %d on a shared handoff", p1, c1)
	}
}

func TestDecommissionKeepsBoundRoute(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, q := range []string{
		`INSERT INTO caddy_nodes (id, name, api_url, node_group_id, is_enabled, approved_at, max_routes)
		   VALUES (2, 'other', 'http://127.0.0.1:2', 1, 1, CURRENT_TIMESTAMP, 10)`,
		`INSERT INTO customer_wg_peer (id, node_id, client_id, name, assigned_ip) VALUES (10, 1, 1, 'base', '100.96.0.3')`,
		`UPDATE routes SET via_wg_peer_id = 10, backend_ip_override = '100.96.0.3' WHERE id = 7`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default()}
	req := httptest.NewRequest(http.MethodPost, "/?force=1", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "1")
	rec := httptest.NewRecorder()
	h.NodesDecommission(rec, req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx)))
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, "rebind+tunnel") {
		t.Fatalf("expected binding refusal, got %q", loc)
	}
	if n, count := nodeLoad(t, db, 1); n != 1 || count != 1 {
		t.Fatalf("source changed: routes=%d count=%d", n, count)
	}
	if _, err := deleteNode(context.Background(), db, 1); !errors.Is(err, errNodeHasRoutes) {
		t.Fatalf("final binding check = %v", err)
	}
}

func partialMigrationDB(t *testing.T) *sql.DB {
	t.Helper()
	db := mtlsTLSEditDB(t)
	for _, q := range []string{
		`INSERT INTO caddy_nodes (id,name,api_url,node_group_id,is_enabled,approved_at,health_status,max_routes)
		 VALUES (2,'edge2','http://127.0.0.1:2',1,1,CURRENT_TIMESTAMP,'healthy',1)`,
		`INSERT INTO routes (id,service_id,caddy_node_id,domain,upstream_port,kind,status)
		 VALUES (8,1,1,'movable.example',10002,'proxy','active')`,
		`UPDATE caddy_nodes SET current_routes=2 WHERE id=1`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func TestPartialDecommissionPushFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		force  bool
		failed int64
		moved  int
	}{
		{"offline source", false, 1, 0},
		{"forced offline source", true, 1, 1},
		{"interrupted handoff", true, 1, 1},
		{"forced failed destination", true, 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := partialMigrationDB(t)
			if _, err := db.Exec(`INSERT INTO customer_wg_peer (id,node_id,client_id,name,assigned_ip)
				VALUES (10,1,1,'base','100.96.0.3')`); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec("UPDATE routes SET via_wg_peer_id=10 WHERE id=7"); err != nil {
				t.Fatal(err)
			}
			replay := tc.name == "interrupted handoff"
			if replay {
				packageExec(t, db, "UPDATE routes SET caddy_node_id=2 WHERE id=8")
				packageExec(t, db, "UPDATE caddy_nodes SET current_routes=1")
				packageExec(t, db, `UPDATE caddy_nodes SET is_draining=1, migration_phase='handoff',
					migration_targets='{"moved":1,"destinations":[2]}' WHERE id=1`)
			}
			calls := map[int64]int{}
			h := &AdminHandlers{DB: func() *sql.DB { return db }, ResyncNode: func(_ context.Context, id int64) error {
				calls[id]++
				if id == tc.failed {
					return errors.New("offline")
				}
				return nil
			}}
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			if tc.force {
				req.URL.RawQuery = "force=1"
			}
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", "1")
			rec := httptest.NewRecorder()
			h.NodesDecommission(rec, req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx)))
			loc, err := url.Parse(rec.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			msg := loc.Query().Get("err")
			if !strings.Contains(msg, fmt.Sprintf("moving %d route(s)", tc.moved)) || calls[2] == 0 {
				t.Fatalf("pushes=%v message=%q", calls, msg)
			}
			if tc.moved == 1 && ((!replay && !strings.Contains(msg, "[7]")) || !strings.Contains(msg, "may still serve") || calls[2] != 1 ||
				countRows(t, db, "SELECT COUNT(*) FROM caddy_nodes WHERE id=1 AND is_enabled=1 AND is_draining=0") != 1) {
				t.Fatalf("missing binding report or repeated handoff: pushes=%v message=%q", calls, msg)
			}
			for id, want := range map[int64]int{1: 2 - tc.moved, 2: tc.moved} {
				if n, counter := nodeLoad(t, db, id); n != want || counter != want {
					t.Fatalf("node %d routes=%d counter=%d, want %d", id, n, counter, want)
				}
			}
			var source int64
			if err := db.QueryRow("SELECT caddy_node_id FROM routes WHERE id=7 AND via_wg_peer_id=10").Scan(&source); err != nil || source != 1 {
				t.Fatalf("remaining binding on node %d, err=%v", source, err)
			}
		})
	}
}

func TestMigrationExcludesSourceDuringStandbyReconciliation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     nodeMigrationMode
		enabled  bool
		failPush bool
	}{
		{"drain", drainNode, true, false},
		{"cancelled drain", drainNode, true, true},
		{"already disabled", drainNode, false, true},
		{"decommission", decommissionNode, true, false},
		{"forced decommission", forceDecommissionNode, true, false},
		{"cancelled decommission", decommissionNode, true, true},
		{"already disabled decommission", forceDecommissionNode, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := mtlsTLSEditDB(t)
			node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("{}"))
			}))
			defer node.Close()
			for _, q := range []string{
				"UPDATE node_groups SET mode='failover'",
				`INSERT INTO caddy_nodes (id,name,api_url,node_group_id,is_enabled,approved_at,health_status,max_routes,current_routes)
				 VALUES (2,'peer','http://127.0.0.1:2',1,1,CURRENT_TIMESTAMP,'healthy',1,1)`,
				"INSERT INTO route_node_assignments (route_id,node_id) VALUES (7,1),(7,2)",
			} {
				if _, err := db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := db.Exec("UPDATE caddy_nodes SET api_url=?, is_enabled=?, wg_ip='10.66.0.2', wg_public_key='source-key' WHERE id=1", node.URL, tc.enabled); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec("UPDATE caddy_nodes SET api_url=? WHERE id=2", node.URL); err != nil {
				t.Fatal(err)
			}
			svc := &routes.Service{DB: db, Logger: slog.Default()}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			swept := false
			h := &AdminHandlers{ResyncNode: func(ctx context.Context, id int64) error {
				// Decommission only pushes the destination before cleanup.
				if !swept && (id == 1 || tc.mode != drainNode) {
					swept = true
					if tc.enabled {
						assertManagementPeer(t, db)
					}
					// The source has just lost its copy and is the only spare peer.
					svc.HealthProbe(ctx)
					if tc.failPush {
						cancel()
						return ctx.Err()
					}
				}
				return nil
			}}
			moved, _, err := h.migrateNodeRoutes(ctx, db, 1, 1, tc.mode)
			if !swept || (err != nil) != tc.failPush {
				t.Fatalf("swept=%v moved=%d err=%v", swept, moved, err)
			}
			var enabled, draining bool
			var copies, slots, anchor int
			if err := db.QueryRow(`SELECT is_enabled, is_draining, current_routes,
				(SELECT COUNT(*) FROM route_node_assignments WHERE node_id=1),
				(SELECT caddy_node_id FROM routes WHERE id=7) FROM caddy_nodes WHERE id=1`).
				Scan(&enabled, &draining, &slots, &copies, &anchor); err != nil {
				t.Fatal(err)
			}
			want := 0
			if tc.failPush {
				want = 1
			}
			wantDraining := !tc.failPush && tc.mode != drainNode
			if draining != wantDraining || enabled != (tc.enabled && (tc.failPush || wantDraining)) || copies != want || slots != want || anchor != 2-want || moved != 1-want {
				t.Fatalf("enabled=%v draining=%v copies=%d slots=%d anchor=%d moved=%d", enabled, draining, copies, slots, anchor, moved)
			}
		})
	}
}

func TestDrainDuringStandbyPreflightWithoutAssignments(t *testing.T) {
	db := mtlsTLSEditDB(t)
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{}"))
	}))
	defer node.Close()
	if _, err := db.Exec("UPDATE node_groups SET mode='failover'"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE caddy_nodes SET api_url=?", node.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO caddy_nodes (id,name,api_url,node_group_id,is_enabled,approved_at,health_status,max_routes)
		VALUES (2,'peer',?,1,1,CURRENT_TIMESTAMP,'healthy',2)`, node.URL); err != nil {
		t.Fatal(err)
	}

	// Route 7 has only an anchor. Pause the first sweep after it selects
	// the route, then let the drain read the empty membership list.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	selected, listed, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var reads, rechecks atomic.Int32
	setMTLSSQLHook(t, func(_ func(string) error, query string) error {
		switch {
		case strings.Contains(query, "SELECT g.id FROM node_groups g"):
			rechecks.Add(1)
		case strings.Contains(query, "r.backend_resolve_node_side") && reads.Add(1) == 1:
			close(selected)
			select {
			case <-listed:
			case <-ctx.Done():
				return ctx.Err()
			}
		case strings.Contains(query, "SELECT id, max_routes - current_routes"):
			close(listed)
			select {
			case <-done:
				if reads.Load() != 1 || rechecks.Load() != 1 {
					return fmt.Errorf("want one preflight and locked recheck across two sweeps, got %d and %d", reads.Load(), rechecks.Load())
				}
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	svc := &routes.Service{DB: db, Logger: slog.Default(), BgCtx: ctx}
	go func() {
		defer close(done)
		svc.HealthProbe(ctx) // Must recheck the stale candidate under lock.
		svc.HealthProbe(ctx) // Must skip the draining anchor at selection.
	}()
	defer func() {
		cancel()
		<-done
	}()
	select {
	case <-selected:
	case <-done:
		t.Fatal("standby preflight never selected route 7")
	}
	db.SetMaxOpenConns(2) // The paused sweep holds the first connection.
	h := &AdminHandlers{ResyncNode: func(context.Context, int64) error { return nil }}
	moved, _, err := h.migrateNodeRoutes(ctx, db, 1, 1, drainNode)
	if err != nil || moved != 1 {
		t.Fatalf("moved=%d err=%v", moved, err)
	}
	var copies int
	if err := db.QueryRow("SELECT COUNT(*) FROM route_node_assignments WHERE route_id=7").Scan(&copies); err != nil || copies != 0 {
		t.Fatalf("unexpected assignments=%d err=%v", copies, err)
	}
	for id, want := range map[int64]int{1: 0, 2: 1} {
		if n, slots := nodeLoad(t, db, id); n != want || slots != want {
			t.Fatalf("node %d routes=%d slots=%d, want %d", id, n, slots, want)
		}
	}
}

func TestMigrationDefersOnlyUnfinishedPreflight(t *testing.T) {
	db := partialMigrationDB(t)
	// Inject the per-route deadline returned by ResolveFailoverPlacements
	// without expiring the request or waiting on a real resolver.
	timedOut := false
	setMTLSSQLHook(t, func(_ func(string) error, query string) error {
		if !timedOut && strings.Contains(query, "r.backend_resolve_node_side") {
			timedOut = true
			return context.DeadlineExceeded
		}
		return nil
	})
	h := &AdminHandlers{ResyncNode: func(context.Context, int64) error { return nil }}
	moved, dests, err := h.migrateNodeRoutes(t.Context(), db, 1, 1, drainNode)
	if moved != 1 || len(dests) != 1 || dests[0] != 2 || !errors.Is(err, errNodeHasRoutes) ||
		!strings.Contains(err.Error(), "DNS preflight timed out for routes [7]") {
		t.Fatalf("moved=%d dests=%v err=%v", moved, dests, err)
	}
	var node int64
	if err := db.QueryRow("SELECT caddy_node_id FROM routes WHERE id=8").Scan(&node); err != nil || node != 2 {
		t.Fatalf("literal route on node %d, err=%v", node, err)
	}
	for _, id := range []int64{1, 2} {
		if n, count := nodeLoad(t, db, id); n != 1 || count != 1 {
			t.Fatalf("node %d routes=%d counter=%d", id, n, count)
		}
	}
}

func TestMigrationLeavesUnsafeRoutesServing(t *testing.T) {
	for _, mode := range []nodeMigrationMode{drainNode, decommissionNode} {
		db := mtlsTLSEditDB(t)
		for _, q := range []string{
			`INSERT INTO caddy_nodes (id,name,api_url,node_group_id,is_enabled,approved_at,health_status,max_routes,tunnel_subnet)
			 VALUES (2,'edge2','http://127.0.0.1:2',1,1,CURRENT_TIMESTAMP,'healthy',10,'100.96.0.0/16')`,
			`UPDATE routes SET backend_ip_override='100.96.0.3' WHERE id=7`,
			`INSERT INTO routes (id,service_id,caddy_node_id,domain,upstream_port,kind,status)
			 VALUES (8,1,1,'movable.example',10002,'proxy','active')`,
			`UPDATE caddy_nodes SET current_routes=2 WHERE id=1`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		pushed := map[int64]bool{}
		h := &AdminHandlers{ResyncNode: func(_ context.Context, id int64) error { pushed[id] = true; return nil }}
		moved, _, err := h.migrateNodeRoutes(context.Background(), db, 1, 1, mode)
		if moved != 1 || !errors.Is(err, errNodeHasRoutes) || !strings.Contains(err.Error(), "[7]") || !pushed[1] || !pushed[2] {
			t.Fatalf("mode=%d moved=%d pushed=%v err=%v", mode, moved, pushed, err)
		}
		if n, counter := nodeLoad(t, db, 1); n != 1 || counter != 1 {
			t.Fatalf("source routes=%d counter=%d", n, counter)
		}
	}
}

func TestDecommissionBoundReplicaRequiresSurvivingMember(t *testing.T) {
	db := mtlsTLSEditDB(t)
	for _, q := range []string{
		`INSERT INTO caddy_nodes (id,name,api_url,node_group_id,is_enabled,approved_at,max_routes,current_routes,tunnel_enabled)
		 VALUES (2,'replica','http://127.0.0.1:2',1,1,CURRENT_TIMESTAMP,10,1,1),
		        (3,'free','http://127.0.0.1:3',1,1,CURRENT_TIMESTAMP,10,0,1)`,
		`UPDATE caddy_nodes SET tunnel_enabled=1 WHERE id=1`,
		`INSERT INTO customer_wg_peer (id,node_id,client_id,peer_group_id,name,assigned_ip,status)
		 VALUES (10,1,1,'g','base','100.96.0.3','revoked'),(11,2,1,'g','copy','100.96.0.4','active')`,
		`UPDATE routes SET via_wg_peer_id=10 WHERE id=7`,
		`INSERT INTO route_node_assignments (route_id,node_id) VALUES (7,1),(7,2)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	h := &AdminHandlers{ResyncNode: func(context.Context, int64) error { return nil }}
	ctx := context.Background()
	if moved, _, err := h.migrateNodeRoutes(ctx, db, 2, 1, decommissionNode); moved != 0 || !errors.Is(err, errNodeHasRoutes) {
		t.Fatalf("removed last usable member: moved=%d err=%v", moved, err)
	}
	if _, err := db.Exec("INSERT INTO route_upstreams (route_id,host,port,enabled) VALUES (7,'192.0.2.1',10001,1)"); err != nil {
		t.Fatal(err)
	}
	if moved, _, err := h.migrateNodeRoutes(ctx, db, 2, 1, decommissionNode); moved != 0 || !errors.Is(err, errNodeHasRoutes) {
		t.Fatalf("pool hid a revoked survivor: moved=%d err=%v", moved, err)
	}
	if _, err := db.Exec("UPDATE customer_wg_peer SET status='active' WHERE id=10"); err != nil {
		t.Fatal(err)
	}
	if moved, _, err := h.migrateNodeRoutes(ctx, db, 2, 1, decommissionNode); err != nil || moved != 1 {
		t.Fatalf("replica moved=%d err=%v", moved, err)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM route_node_assignments WHERE route_id=7 AND node_id<>1").Scan(&n); err != nil || n != 0 {
		t.Fatalf("extra assignments=%d err=%v", n, err)
	}
	if n, counter := nodeLoad(t, db, 1); n != 1 || counter != 1 {
		t.Fatalf("anchor routes=%d counter=%d", n, counter)
	}
}
