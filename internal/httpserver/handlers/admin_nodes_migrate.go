package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// A peer can anchor a binding even when the route is served elsewhere.
func checkNodeBindings(ctx context.Context, db rowsQuerier, nodeID int64) error {
	q := `SELECT r.id FROM routes r WHERE EXISTS (
	        SELECT 1 FROM customer_wg_peer p WHERE p.node_id = ?
	        AND p.id IN (r.via_wg_peer_id, r.sso_via_wg_peer_id, r.dns_resolver_via_wg_peer_id))`
	rows, err := db.QueryContext(ctx, q+" ORDER BY r.id", nodeID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(ids) != 0 {
		return fmt.Errorf("%w - rebind tunnel routes %v first", errNodeHasRoutes, ids)
	}
	return nil
}

// Lock the peers before the final check so a concurrent binding cannot be
// cleared by the node deletion cascade. SQLite serializes the transaction.
func deleteNode(ctx context.Context, db *sql.DB, nodeID int64) (sql.Result, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var id int64
	err = tx.QueryRowContext(ctx, "SELECT id FROM caddy_nodes WHERE id = ?"+store.ForUpdate(), nodeID).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	const peers = "SELECT id FROM customer_wg_peer WHERE node_id = ?"
	query := peers
	if store.ForUpdate() != "" {
		query = peers + " FOR UPDATE"
	}
	rows, err := tx.QueryContext(ctx, query, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := checkNodeBindings(ctx, tx, nodeID); err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM caddy_nodes WHERE id = ?", nodeID)
	if err != nil {
		return nil, err
	}
	return res, tx.Commit()
}

// nodeMove is one route membership leaving the source for dest.
type nodeMove struct {
	route, dest int64
	binding     string
	answers     *routes.PlacementDNS
	replica     bool
	anchor      bool // source is the route's caddy_node_id
	srcRow      bool // source has a route_node_assignments row to carry over
	shared      bool // dest already serves the route: no new slot, source row dropped
}

type nodeMigrationMode uint8

const (
	decommissionNode nodeMigrationMode = iota
	forceDecommissionNode
	drainNode
)

var errMigrationPending = errors.New("node migration pending - retry the drain or decommission on the source first")

const releaseDrain = "UPDATE caddy_nodes SET is_draining = 0, migration_phase = NULL, migration_targets = NULL WHERE id = ?"
const releasePlanning = releaseDrain + " AND migration_phase = 'planning'"

// Serialize with the destination reservation before checking committed handoffs.
// A plain delete must also leave an interrupted source alone.
func markDraining(ctx context.Context, db *sql.DB, id int64, deleting bool) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)
	res, err := tx.ExecContext(ctx, "UPDATE caddy_nodes SET is_draining=1, migration_phase='planning' WHERE id=? AND is_draining=0", id)
	if err != nil {
		return err
	}
	_, held, err := routes.NodeMigrationState(ctx, tx, id, false)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); held || (deleting && n == 0) {
		return errMigrationPending
	}
	return tx.Commit()
}

func lockNodeDeletion(ctx context.Context, db *sql.DB, id int64) (func(), error) {
	unlock, err := routes.LockMigration(ctx, db, id)
	if err != nil {
		return nil, err
	}
	if err := markDraining(ctx, db, id, true); err != nil {
		unlock()
		return nil, err
	}
	return func() {
		defer unlock()
		finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = db.ExecContext(finish, releasePlanning, id)
	}, nil
}

// migrateNodeRoutes moves a node's route memberships (anchor and fan-out
// assignments) onto same-group peers that do not already serve the route,
// spreading them by free capacity. Reservation or destination push failures
// put everything back on the source. A drain picks only healthy peers,
// leaves WG-tunneled routes behind and re-syncs the source.
func (h *AdminHandlers) migrateNodeRoutes(ctx context.Context, db *sql.DB, src, group int64, mode nodeMigrationMode) (int, []int64, error) {
	unlock, err := routes.LockMigration(ctx, db, src)
	if err != nil {
		return 0, nil, err
	}
	defer unlock()
	return h.migrateNodeRoutesLocked(ctx, db, src, group, mode)
}

func (h *AdminHandlers) migrateNodeRoutesLocked(ctx context.Context, db *sql.DB, src, group int64, mode nodeMigrationMode) (moved int, destinations []int64, retErr error) {
	if err := markDraining(ctx, db, src, false); err != nil {
		return 0, nil, err
	}
	var phase string
	var replayTargets sql.NullString
	var hasStreams bool
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(migration_phase, 'cleanup'), migration_targets,
		EXISTS(SELECT 1 FROM stream_routes WHERE caddy_node_id = n.id)
		FROM caddy_nodes n WHERE id = ? AND is_draining = 1`, src).Scan(&phase, &replayTargets, &hasStreams); err != nil {
		return 0, nil, err
	}
	drain := mode == drainNode
	// Only release planning on failure. Both directions of a committed
	// handoff must survive ambiguous commit errors and interrupted pushes.
	completed := false
	defer func() {
		if phase == "cleanup" {
			return
		}
		finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		q := releaseDrain
		switch {
		case !completed:
			q = releasePlanning
		case retErr == nil && drain:
			q = "UPDATE caddy_nodes SET is_draining = 0, is_enabled = 0, migration_phase = NULL, migration_targets = NULL WHERE id = ?"
		case retErr == nil:
			q = "UPDATE caddy_nodes SET migration_phase = 'cleanup', migration_targets = NULL WHERE id = ?"
		}
		if _, err := db.ExecContext(finish, q, src); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("finish node drain: %w", err))
		}
	}()
	if err := h.Routes.WaitForPublish(ctx, src); err != nil {
		return 0, nil, err
	}
	if hasStreams {
		return 0, nil, fmt.Errorf("%w - move or delete stream listeners first", errNodeHasRoutes)
	}
	if (drain || replayTargets.Valid) && h.ResyncNode == nil {
		return 0, nil, errors.New("node resync unavailable")
	}
	var pending nodeHandoff
	switch phase {
	case "cleanup":
		if drain {
			return 0, nil, errors.New("node awaiting decommission cleanup")
		}
	case "handoff", "rollback", "restore":
		if err := json.Unmarshal([]byte(replayTargets.String), &pending); err != nil || len(pending.Destinations) == 0 {
			return 0, nil, errors.New("missing or invalid node migration targets")
		}
		switch phase {
		case "restore":
			if err := h.restoreNode(ctx, db, src, pending.Destinations); err != nil {
				return 0, nil, err
			}
			pending = nodeHandoff{}
		case "rollback":
			// A crash before the reverse commit left memberships on the peers.
			if _, err := db.ExecContext(ctx, "UPDATE caddy_nodes SET migration_phase='handoff' WHERE id=?", src); err != nil {
				return 0, nil, err
			}
			phase = "handoff"
		}
	case "planning":
	default:
		return 0, nil, errors.New("unknown node migration phase")
	}
	where := ` WHERE (r.caddy_node_id = ? OR EXISTS (SELECT 1 FROM route_node_assignments s
		        WHERE s.route_id = r.id AND s.node_id = ?))`
	type routeRow struct {
		id, anchor int64
		binding    string
		bound      bool
	}
	var rts []routeRow
	var candidates []int64
	members := map[int64]map[int64]bool{} // route -> assigned nodes
	//nolint:gosec // Fixed membership predicate with bound node IDs.
	routeRows, err := db.QueryContext(ctx, "SELECT r.id, COALESCE(r.caddy_node_id, 0), r.route_binding, r.via_wg_peer_id IS NOT NULL FROM routes r"+where+" ORDER BY r.id", src, src)
	if err != nil {
		return 0, nil, fmt.Errorf("list routes: %w", err)
	}
	defer func() { _ = routeRows.Close() }()
	for routeRows.Next() {
		var r routeRow
		if err := routeRows.Scan(&r.id, &r.anchor, &r.binding, &r.bound); err != nil {
			return 0, nil, err
		}
		rts = append(rts, r)
		// Bound anchors stay put. Only decommission can drop a bound replica.
		if !r.bound || (!drain && r.anchor != src) {
			candidates = append(candidates, r.id)
		}
		members[r.id] = map[int64]bool{}
	}
	if err := routeRows.Err(); err != nil {
		return 0, nil, fmt.Errorf("list routes: %w", err)
	}
	if phase == "handoff" || len(rts) == 0 {
		for _, dest := range pending.Destinations {
			if err := h.ResyncNode(ctx, dest); err != nil {
				return 0, nil, fmt.Errorf("retry handoff to node %d: %w", dest, err)
			}
		}
		var remaining error
		if len(rts) != 0 {
			remaining = fmt.Errorf("%w - retry migration for remaining routes", errNodeHasRoutes)
		} else if !drain {
			remaining = checkNodeBindings(ctx, db, src)
			if remaining != nil && !errors.Is(remaining, errNodeHasRoutes) {
				return 0, nil, remaining
			}
		}
		if drain || (remaining != nil && phase == "handoff") {
			if err := h.ResyncNode(routes.WithMigrationSource(ctx, src), src); err != nil {
				if mode == forceDecommissionNode {
					completed = true
					return pending.Moved, pending.Destinations, fmt.Errorf("source node %d may still serve moved routes. %w (sync failed: %w)", src, remaining, err)
				}
				return 0, nil, fmt.Errorf("retry source sync: %w", err)
			}
		}
		completed = true
		return pending.Moved, pending.Destinations, remaining
	}
	if phase == "cleanup" {
		return 0, nil, errors.New("draining node still has route memberships, cannot retry cleanup")
	}
	//nolint:gosec // Same membership predicate as the route lookup.
	rows, err := db.QueryContext(ctx,
		"SELECT a.route_id, a.node_id FROM route_node_assignments a JOIN routes r ON r.id = a.route_id"+where, src, src)
	if err != nil {
		return 0, nil, fmt.Errorf("list assignments: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var rid, nid int64
		if err := rows.Scan(&rid, &nid); err != nil {
			return 0, nil, err
		}
		if m := members[rid]; m != nil {
			m[nid] = true
		}
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("list assignments: %w", err)
	}

	// Full peers stay listed: an anchor may fall back to a peer already serving the route.
	cq := `SELECT id, max_routes - current_routes FROM caddy_nodes
		 WHERE node_group_id = ? AND id <> ? AND is_enabled = 1 AND is_draining = 0 AND approved_at IS NOT NULL`
	if drain {
		cq += " AND health_status = 'healthy'"
	}
	//nolint:gosec // The drain flag adds only a fixed health filter.
	peerRows, err := db.QueryContext(ctx, cq+" ORDER BY (current_routes / GREATEST(max_routes,1)) ASC, priority DESC, id ASC", group, src)
	if err != nil {
		return 0, nil, fmt.Errorf("list peers: %w", err)
	}
	defer func() { _ = peerRows.Close() }()
	type peer struct {
		id   int64
		free int
	}
	var peers []*peer
	for peerRows.Next() {
		p := &peer{}
		if err := peerRows.Scan(&p.id, &p.free); err != nil {
			return 0, nil, err
		}
		peers = append(peers, p)
	}
	if err := peerRows.Err(); err != nil {
		return 0, nil, fmt.Errorf("list peers: %w", err)
	}

	plans := routes.ResolveFailoverPlacements(ctx, db, candidates)
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	moves := make([]nodeMove, 0, len(rts))
	dests := make([]int64, 0, min(len(peers), len(rts)))
	var left, unfinished []int64
	seen := map[int64]bool{}
	for _, r := range rts {
		plan, ok := plans[r.id]
		if !ok {
			left = append(left, r.id)
			continue
		}
		if errors.Is(plan.Err, context.DeadlineExceeded) {
			unfinished = append(unfinished, r.id)
			continue
		}
		if plan.Err != nil {
			return 0, nil, plan.Err
		}
		m := nodeMove{
			route: r.id, binding: r.binding, anchor: r.anchor == src, srcRow: members[r.id][src],
			replica: r.bound, answers: plan.Answers,
		}
		// Prefer a free slot, then an existing copy. A bound replica
		// can only be removed in favour of an existing, usable copy.
		refused := m.replica
		for _, shared := range []bool{false, true} {
			for _, p := range peers {
				existing := members[r.id][p.id] || p.id == r.anchor
				if existing != shared || (!shared && p.free <= 0) || (m.replica && !shared) {
					continue
				}
				if m.replica {
					err := checkSurvivingReplica(ctx, db, r.id, src, p.id)
					if errors.Is(err, sql.ErrNoRows) {
						continue
					}
					if err != nil {
						return 0, nil, err
					}
				}
				err := routes.CheckRoutePlacement(ctx, db, r.id, p.id, m.replica, m.answers)
				if errors.Is(err, routes.ErrForeignTunnel) || errors.Is(err, routes.ErrTunnelNotOnNode) {
					refused = true
					continue
				}
				if err != nil {
					return 0, nil, err
				}
				m.dest, m.shared = p.id, shared
				if !shared {
					p.free--
				}
				break
			}
			if m.dest != 0 {
				break
			}
		}
		if m.dest == 0 {
			if refused {
				left = append(left, r.id)
			}
			continue
		}
		moves = append(moves, m)
		if !seen[m.dest] {
			seen[m.dest] = true
			dests = append(dests, m.dest)
		}
	}
	if len(moves)+len(left)+len(unfinished) < len(rts) {
		return 0, nil, fmt.Errorf("peers in the same group have room for %d of %d route(s) - add capacity first",
			len(moves), len(rts))
	}

	var remaining error
	if len(left) > 0 {
		remaining = fmt.Errorf("%w - rebind tunnel or change destination for routes %v left on node %d", errNodeHasRoutes, left, src)
	}
	if len(unfinished) > 0 {
		remaining = errors.Join(remaining, fmt.Errorf("%w - DNS preflight timed out for routes %v left on node %d, retry migration", errNodeHasRoutes, unfinished, src))
	}
	if !drain {
		if err := checkNodeBindings(ctx, db, src); err != nil {
			if !errors.Is(err, errNodeHasRoutes) {
				return 0, nil, err
			}
			remaining = errors.Join(remaining, err)
		}
	}
	if len(moves) == 0 {
		return 0, nil, remaining
	}
	if h.ResyncNode == nil {
		return 0, nil, errors.New("node resync unavailable")
	}
	if err := applyNodeMoves(ctx, db, src, moves, dests); err != nil {
		return 0, nil, err
	}
	targets := dests
	if drain || remaining != nil {
		// Decommission clears the source itself, with a force path for dead nodes.
		targets = append(append([]int64(nil), dests...), src)
	}
	for i, d := range targets {
		pushCtx := ctx
		if d == src {
			pushCtx = routes.WithMigrationSource(ctx, src)
		}
		if perr := h.ResyncNode(pushCtx, d); perr != nil {
			// A forced partial decommission keeps the source row for the
			// remaining bindings. An offline source cannot undo a handoff.
			if d == src && mode == forceDecommissionNode {
				completed = true
				return len(moves), dests, fmt.Errorf("source node %d may still serve moved routes. %w (sync failed: %w)", src, remaining, perr)
			}
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
			defer cancel()
			// Fence background writers before reversing memberships. Until
			// the reverse commit a crash can still replay the forward plan.
			if _, err := db.ExecContext(cctx, "UPDATE caddy_nodes SET migration_phase='rollback' WHERE id=?", src); err != nil {
				return 0, nil, err
			}
			if err := h.Routes.WaitForPublish(cctx, dests...); err != nil {
				return 0, nil, err
			}
			if rerr := applyNodeMoves(cctx, db, src, moves, nil); rerr != nil {
				return 0, nil, fmt.Errorf("push to node %d failed (%v) and rollback failed: %w", d, perr, rerr)
			}
			if err := h.restoreNode(cctx, db, src, dests[:min(i+1, len(dests))]); err != nil {
				return 0, nil, fmt.Errorf("push to node %d failed (%v): %w", d, perr, err)
			}
			return 0, nil, fmt.Errorf("push to node %d failed, migration rolled back: %w", d, perr)
		}
	}
	completed = true
	return len(moves), dests, remaining
}

func (h *AdminHandlers) restoreNode(ctx context.Context, db *sql.DB, src int64, dests []int64) error {
	if err := h.ResyncNode(routes.WithMigrationSource(ctx, src), src); err != nil {
		return fmt.Errorf("retry migration to restore source node %d: %w", src, err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE caddy_nodes SET migration_phase='planning', migration_targets=NULL WHERE id=?", src); err != nil {
		return err
	}
	var errs []error
	for _, id := range dests {
		if err := h.ResyncNode(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("node %d: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// A pool may shadow the primary at placement time. Removing an HA copy
// still requires a surviving binding, even while the pool is enabled.
func checkSurvivingReplica(ctx context.Context, db rowQuerier, route, src, dest int64) error {
	lock := ""
	if _, ok := db.(*sql.Tx); ok {
		lock = store.ForUpdate()
	}
	var serving int
	return db.QueryRowContext(ctx, `SELECT 1 FROM routes r
	    JOIN services s ON s.id = r.service_id
	    JOIN caddy_nodes n ON n.id = ?
	    JOIN customer_wg_peer b ON b.id = r.via_wg_peer_id
	    JOIN customer_wg_peer m ON m.client_id = b.client_id AND m.node_id = n.id
	     AND m.status <> 'revoked' AND (m.id = b.id OR m.peer_group_id = b.peer_group_id)
	   WHERE r.id = ? AND r.caddy_node_id <> ? AND b.node_id <> ?
	     AND (b.client_id = s.client_id OR s.client_id IN (`+routes.OperatorClientsSQL+`))
	     AND n.tunnel_enabled = 1 AND n.is_enabled = 1 AND n.is_draining = 0 AND n.approved_at IS NOT NULL
	     AND (r.caddy_node_id = n.id OR EXISTS (SELECT 1 FROM route_node_assignments a
	          WHERE a.route_id = r.id AND a.node_id = n.id))`+lock, dest, route, src, src).Scan(&serving)
}

type nodeHandoff struct {
	Moved        int     `json:"moved"`
	Destinations []int64 `json:"destinations"`
}

// Commit memberships, counters and the replay plan together. A nil
// destination list starts source restoration and keeps the replay plan.
func applyNodeMoves(ctx context.Context, db *sql.DB, src int64, moves []nodeMove, dests []int64) error {
	revert := dests == nil
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Forward moves must hit exactly one row; revert is best-effort.
	exec := func(msg, q string, args ...any) error {
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return err
		}
		if c, _ := res.RowsAffected(); c != 1 && !revert {
			return errors.New(msg)
		}
		return nil
	}
	const changed = "routes changed during migration, retry"
	// Even if every moved route was deleted, rollback must enter restore.
	releases := map[int64]int{src: 0}
	for _, m := range moves {
		// Deletion during a push already released the destination slot.
		var binding string
		//nolint:gosec // ForUpdate adds only the driver's fixed lock clause.
		err := tx.QueryRowContext(ctx, "SELECT route_binding FROM routes WHERE id = ?"+store.ForUpdate(), m.route).Scan(&binding)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err != nil || binding != m.binding {
			if revert {
				continue
			}
			return errors.New(changed)
		}
		releases[src]++
		from, to := src, m.dest
		if revert {
			from, to = m.dest, src
		} else if err := routes.CheckRoutePlacement(ctx, tx, m.route, to, m.replica, m.answers); err != nil {
			return fmt.Errorf("route %d on node %d: %w", m.route, to, err)
		}
		if m.shared && !m.replica && !revert {
			if err := routes.LockPlacementNode(ctx, tx, to); err != nil {
				return fmt.Errorf("shared destination unavailable: %w", err)
			}
		}
		if m.replica && !revert {
			if err := checkSurvivingReplica(ctx, tx, m.route, src, to); err != nil {
				return fmt.Errorf("surviving replica changed: %w", err)
			}
		}
		if !m.shared && revert {
			releases[m.dest]++
		} else if !m.shared {
			q := "UPDATE caddy_nodes SET current_routes = current_routes + 1 WHERE id = ? AND is_enabled = 1 AND is_draining = 0 AND current_routes + 1 <= max_routes"
			if err := exec(fmt.Sprintf("node %d ran out of capacity, retry", m.dest), q, m.dest); err != nil {
				return err
			}
		}
		if m.anchor {
			if err := exec(changed, "UPDATE routes SET caddy_node_id = ? WHERE id = ? AND caddy_node_id = ?", to, m.route, from); err != nil {
				return err
			}
		}
		if !m.srcRow {
			continue
		}
		q, args := "UPDATE route_node_assignments SET node_id = ? WHERE route_id = ? AND node_id = ?", []any{to, m.route, from}
		switch {
		case m.shared && revert:
			q, args = store.InsertOrIgnore()+" INTO route_node_assignments (route_id, node_id) VALUES (?, ?)", []any{m.route, src}
		case m.shared:
			q, args = "DELETE FROM route_node_assignments WHERE route_id = ? AND node_id = ?", []any{m.route, src}
		}
		if err := exec(changed, q, args...); err != nil {
			return err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(releases)) {
		count := releases[id]
		switch {
		case id != src:
			_, err = tx.ExecContext(ctx, "UPDATE caddy_nodes SET current_routes = GREATEST(0, current_routes - ?) WHERE id = ?", count, id)
		case revert:
			_, err = tx.ExecContext(ctx, `UPDATE caddy_nodes SET current_routes = current_routes + ?,
				migration_phase = 'restore' WHERE id = ?`, count, src)
		default:
			targets, jerr := json.Marshal(nodeHandoff{Moved: count, Destinations: dests})
			if jerr != nil {
				return jerr
			}
			err = exec(changed, `UPDATE caddy_nodes SET current_routes = GREATEST(0, current_routes - ?),
				migration_phase = 'handoff', migration_targets = ?
				WHERE id = ? AND is_draining = 1 AND migration_phase = 'planning'`, count, string(targets), src)
		}
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}
