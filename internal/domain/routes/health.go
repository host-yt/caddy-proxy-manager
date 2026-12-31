// Node health probing and automatic failover.
package routes

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// HealthProbe sweeps every enabled node in parallel, GETs its /config/
// endpoint, and updates health_status (+ last_seen_at on success). Errors are logged,
// not returned. Bounded concurrency keeps slow nodes from delaying the
// rest. Designed to be called every ~30s from a background ticker.
const healthProbeWorkers = 8

type nodeWorkloads struct {
	http, streams bool
}

func liveStreamConfig(live []byte) bool {
	if !bytes.Contains(live, []byte(`"layer4"`)) {
		return false
	}
	var cfg map[string]any
	if json.Unmarshal(live, &cfg) != nil {
		return false
	}
	raw, _ := lookupConfigPath(cfg, "apps/layer4/servers")
	if servers, _ := raw.(map[string]any); len(servers) > 0 {
		return true
	}
	raw, _ = lookupConfigPath(cfg, "apps/http/servers/srv0/listener_wrappers")
	wrappers, _ := raw.([]any)
	for _, raw := range wrappers {
		if wrapper, _ := raw.(map[string]any); wrapper["wrapper"] == "layer4" {
			return true
		}
	}
	return false
}

func (s *Service) HealthProbe(ctx context.Context) {
	if s.DB == nil {
		return
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT n.id, n.api_url, n.current_routes > 0,
		       CASE WHEN n.modules_probed_at IS NOT NULL THEN n.has_l4 ELSE ? END
		       AND EXISTS (SELECT 1 FROM stream_routes sr JOIN services sv ON sv.id = sr.service_id
		                   WHERE sr.caddy_node_id = n.id AND sr.status = 'active'
		                     AND sr.quarantined_at IS NULL AND sv.status = 'active')
		  FROM caddy_nodes n WHERE `+store.NodeLive("n"), s.Layer4ModuleAvailable)
	if err != nil {
		s.Logger.Warn("health: list nodes", "err", err)
		return
	}
	type nodeProbe struct {
		id     int64
		apiURL string
		want   nodeWorkloads
	}
	var probes []nodeProbe
	for rows.Next() {
		var p nodeProbe
		if err := rows.Scan(&p.id, &p.apiURL, &p.want.http, &p.want.streams); err == nil {
			probes = append(probes, p)
		}
	}
	rows.Close()

	sem := make(chan struct{}, healthProbeWorkers)
	var wg sync.WaitGroup
	recovered := make(chan int64, len(probes))
	for _, p := range probes {
		p := p
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer recoverBg(s.Logger, "healthProbe")
			defer wg.Done()
			defer func() { <-sem }()
			client := s.NodeClient(ctx, p.id, p.apiURL)
			if err := client.BlockedReason(); err != nil {
				// No request can leave the panel. Clear even a stale "down"
				// so AutoFailover waits for a real failed probe.
				if s.Logger != nil {
					s.Logger.Warn("health: admin transport blocked", "node_id", p.id, "err", err)
				}
				_, _ = s.DB.ExecContext(ctx,
					"UPDATE caddy_nodes SET health_status = 'unknown' WHERE id = ?", p.id)
				s.markHealth(p.id, "unknown")
				return
			}
			status := "down"
			probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			probeStart := time.Now()
			live, probeErr := client.GetRaw(probeCtx, "/config/")
			rttMs := int(time.Since(probeStart).Milliseconds())
			if probeErr == nil {
				status = "healthy"
			}
			cancel()
			// last_seen_at = last successful contact; AutoFailover and the
			// node_offline alert measure the outage from it.
			if probeErr == nil {
				_, _ = s.DB.ExecContext(ctx,
					"UPDATE caddy_nodes SET health_status = ?, last_seen_at = NOW() WHERE id = ?",
					status, p.id)
			} else {
				_, _ = s.DB.ExecContext(ctx,
					"UPDATE caddy_nodes SET health_status = ? WHERE id = ?", status, p.id)
			}
			// Only a successful probe reflects real RTT - a failed/timed-out
			// probe measures the timeout, not the network.
			if probeErr == nil {
				s.recordRTT(ctx, p.id, rttMs, probeStart)
			}

			// A restart shorter than the probe interval never looks "down":
			// detect it by HTTP routes or streams vanishing from the config.
			lost := false
			if probeErr == nil {
				has := nodeWorkloads{http: bytes.Contains(live, []byte(`"@id"`)), streams: liveStreamConfig(live)}
				previous, seen := s.hadRoutes.Swap(p.id, has)
				had, _ := previous.(nodeWorkloads)
				// A new leader has no history: an empty node that should
				// hold routes counts as lost too.
				lost = (!has.http && (had.http || (!seen && p.want.http))) ||
					(!has.streams && (had.streams || (!seen && p.want.streams)))
				if lost {
					// Durable, so a failed push is retried.
					if err := s.markPushPending(ctx, s.DB, p.id); err != nil {
						s.Logger.Warn("health: mark push", "node_id", p.id, "err", err)
					}
				}
			}

			// Auto-resync: node came back online (was down/unknown, now healthy).
			// Caddy may have lost its config on restart, so re-push from DB.
			if status == "healthy" && (s.markHealthAndChanged(p.id, status) || lost) {
				recovered <- p.id
			} else {
				s.markHealth(p.id, status)
			}
		}()
	}
	wg.Wait()
	close(recovered)
	resync := make(map[int64]bool)
	for id := range recovered {
		resync[id] = true
	}
	if err := s.reconcileStandbys(ctx, resync); err != nil {
		s.Logger.Warn("health: reconcile standbys", "err", err)
	}
	if err := s.reconcilePeers(ctx, resync); err != nil {
		s.Logger.Warn("health: reconcile peers", "err", err)
	}
	if len(resync) > 0 {
		go s.pushNodesConcurrent(s.BackgroundCtx(), slices.Collect(maps.Keys(resync)), "auto-resync on recovery")
	}
	s.pruneRTTSamples(ctx)
}

// A recovery edge can be missed during a restart, or precede the commit
// of a route placed while the secondary was down.
func (s *Service) reconcileStandbys(ctx context.Context, resync map[int64]bool) error {
	rows, err := s.DB.QueryContext(ctx, `SELECT r.id FROM node_groups g
		JOIN caddy_nodes n ON n.node_group_id = g.id
		JOIN routes r ON r.caddy_node_id = n.id
		WHERE g.mode = 'failover' AND n.is_enabled = 1 AND n.is_draining = 0 AND r.id > ?
		  AND NOT EXISTS (SELECT 1 FROM route_node_assignments a WHERE a.route_id = r.id AND a.node_id <> n.id)
		  AND EXISTS (SELECT 1 FROM caddy_nodes p WHERE p.node_group_id = g.id AND p.id <> n.id
		      AND p.health_status = 'healthy' AND p.is_enabled = 1 AND p.is_draining = 0 AND p.approved_at IS NOT NULL
		      AND p.current_routes < p.max_routes)
		ORDER BY r.id LIMIT ?`, s.standbyCursor.Load(), failoverBatch)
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
	plans := ResolveFailoverPlacements(ctx, s.DB, ids)
	for _, id := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.standbyCursor.Store(id)
		plan := plans[id]
		if plan.Err != nil {
			continue
		}
		dest, err := s.addStandby(ctx, id, plan.Answers)
		if err != nil && !errors.Is(err, errNoFailoverPeer) && !errors.Is(err, sql.ErrNoRows) {
			s.Logger.Warn("health: add standby", "route_id", id, "err", err)
		}
		if dest != 0 {
			resync[dest] = true
		}
	}
	if len(ids) < failoverBatch {
		s.standbyCursor.Store(0)
	}
	return nil
}

func (s *Service) addStandby(ctx context.Context, routeID int64, answers *PlacementDNS) (int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer rollbackRouteWrite(tx)
	nodes, err := routeNodes(ctx, tx, 0, routeID)
	if err != nil || len(nodes) != 1 {
		return 0, err
	}
	// A drain can snapshot the anchor assignments during
	// DNS preflight. Lock it before creating either assignment.
	var groupID int64
	if err := tx.QueryRowContext(ctx, `SELECT g.id FROM node_groups g
		JOIN caddy_nodes n ON n.node_group_id = g.id
		WHERE n.id = ? AND n.is_enabled = 1 AND n.is_draining = 0 AND g.mode = 'failover'`+store.ForUpdate(), nodes[0]).Scan(&groupID); err != nil {
		return 0, err
	}
	dest, claimed, err := failoverDestination(ctx, tx, routeID, nodes[0], groupID, answers, true, nil)
	if err != nil || !claimed {
		return 0, err
	}
	// A route created without a standby has no assignment rows at all.
	if _, err := tx.ExecContext(ctx, store.InsertOrIgnore()+
		" INTO route_node_assignments (route_id, node_id) VALUES (?, ?)", routeID, nodes[0]); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO route_node_assignments (route_id, node_id) VALUES (?, ?)", routeID, dest); err != nil {
		return 0, err
	}
	if err := s.markPushPending(ctx, tx, dest); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return dest, nil
}

// Fan-out is written when a route activates, so a node that joins an
// active_active group later (or a group promoted to it) starts with nothing.
func (s *Service) reconcilePeers(ctx context.Context, resync map[int64]bool) error {
	rows, err := s.DB.QueryContext(ctx, `SELECT r.id, p.id FROM node_groups g
		JOIN caddy_nodes n ON n.node_group_id = g.id
		JOIN routes r ON r.caddy_node_id = n.id
		JOIN caddy_nodes p ON p.node_group_id = g.id AND p.id <> n.id
		WHERE g.mode = 'active_active' AND n.is_enabled = 1 AND n.is_draining = 0 AND r.id > ?
		  AND r.status IN ('active','dns_ok','pending_ssl')
		  AND p.health_status = 'healthy' AND p.is_enabled = 1 AND p.is_draining = 0 AND p.approved_at IS NOT NULL
		  AND p.current_routes < p.max_routes
		  AND NOT EXISTS (SELECT 1 FROM route_node_assignments a WHERE a.route_id = r.id AND a.node_id = p.id)
		ORDER BY r.id, p.id LIMIT ?`, s.peerCursor.Load(), failoverBatch)
	if err != nil {
		return err
	}
	defer rows.Close()
	type gap struct{ route, node int64 }
	var gaps []gap
	var ids []int64
	for rows.Next() {
		var g gap
		if err := rows.Scan(&g.route, &g.node); err != nil {
			return err
		}
		if len(ids) == 0 || ids[len(ids)-1] != g.route {
			ids = append(ids, g.route)
		}
		gaps = append(gaps, g)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	plans := ResolveFailoverPlacements(ctx, s.DB, ids)
	for _, g := range gaps {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.peerCursor.Store(g.route)
		if plans[g.route].Err != nil {
			continue
		}
		added, err := s.addPeer(ctx, g.route, g.node, plans[g.route].Answers)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			s.Logger.Warn("health: add peer", "route_id", g.route, "node_id", g.node, "err", err)
		}
		if added {
			resync[g.node] = true
		}
	}
	if len(gaps) < failoverBatch {
		s.peerCursor.Store(0)
	}
	return nil
}

func (s *Service) addPeer(ctx context.Context, routeID, peer int64, answers *PlacementDNS) (bool, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer rollbackRouteWrite(tx)
	// Lock the anchor first, as drain does.
	var anchor int64
	if err := tx.QueryRowContext(ctx, `SELECT n.id FROM routes r
		JOIN caddy_nodes n ON n.id = r.caddy_node_id
		JOIN node_groups g ON g.id = n.node_group_id
		WHERE r.id = ? AND n.is_enabled = 1 AND n.is_draining = 0 AND g.mode = 'active_active'`+store.ForUpdate(),
		routeID).Scan(&anchor); err != nil {
		return false, err
	}
	err = CheckRoutePlacement(ctx, tx, routeID, peer, true, answers)
	if errors.Is(err, ErrForeignTunnel) || errors.Is(err, ErrTunnelNotOnNode) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE caddy_nodes SET current_routes = current_routes + 1
		WHERE id = ? AND current_routes < max_routes AND is_enabled = 1 AND is_draining = 0 AND approved_at IS NOT NULL`, peer)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	// A route activated while the group had one node has no rows at all.
	if _, err := tx.ExecContext(ctx, store.InsertOrIgnore()+
		" INTO route_node_assignments (route_id, node_id) VALUES (?, ?)", routeID, anchor); err != nil {
		return false, err
	}
	// Plain insert: losing a race must roll the slot claim back.
	if _, err := tx.ExecContext(ctx, "INSERT INTO route_node_assignments (route_id, node_id) VALUES (?, ?)", routeID, peer); err != nil {
		return false, err
	}
	if err := s.markPushPending(ctx, tx, peer); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// markHealthAndChanged records new status and returns true iff this is a
// recovery transition (previously down or blocked, now healthy).
// First-observation healthy returns false (handled by boot-time PushAll).
func (s *Service) markHealthAndChanged(id int64, status string) bool {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if s.lastHealth == nil {
		s.lastHealth = map[int64]string{}
	}
	prev, seen := s.lastHealth[id]
	s.lastHealth[id] = status
	return seen && (prev == "down" || prev == "unknown") && status == "healthy"
}

func (s *Service) markHealth(id int64, status string) {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if s.lastHealth == nil {
		s.lastHealth = map[int64]string{}
	}
	s.lastHealth[id] = status
}

// AutoFailover migrates routes off Caddy nodes that have been "down"
// for more than the grace window onto the lowest-loaded healthy peer
// in the same node_group. Routes bound to a WG tunnel (via_wg_peer_id)
// are SKIPPED - their wg-tun0 only exists on the failed node, so
// moving them silently would yield 502s with no clear cause. Those
// routes need explicit operator intervention (HA tunnel mode or
// re-issue tunnel on a new node).
//
// Active streams in failover groups move to Layer 4-capable peers with
// an available listener when their upstreams can move between nodes.
//
// Obeys the failover switch (failover.auto_enabled, else
// ENABLE_AUTO_FAILOVER): with it off, routes stay put on a down node.
//
// Called by a leader-only ticker on a 2-min cadence; designed to be
// idempotent (no-op when no node is down or no peer has capacity).
const failoverGraceMinutes = 5
const failoverBatch = 500

func (s *Service) AutoFailover(ctx context.Context) {
	if s.DB == nil || !store.AutoFailoverEnabled(ctx, s.DB, s.AutoFailoverEnabled) {
		return
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT r.id, r.domain, r.caddy_node_id, n.node_group_id, r.via_wg_peer_id, sv.client_id
		 FROM routes r
		 JOIN caddy_nodes n ON n.id = r.caddy_node_id
		 JOIN services sv ON sv.id = r.service_id
		 WHERE `+store.NodeLive("n")+`
		   AND n.is_draining = 0 AND n.health_status = 'down'
		   AND n.last_seen_at < `+store.DateSubParam("MINUTE")+`
		   AND r.status IN ('active','dns_ok','pending_ssl')
		   AND r.id > ?
		 ORDER BY r.id ASC LIMIT ?`, failoverGraceMinutes, s.failoverCursor.Load(), failoverBatch)
	if err != nil {
		s.Logger.Warn("autofailover: list candidates", "err", err)
		return
	}
	type candidate struct {
		id         int64
		domain     string
		fromNodeID int64
		groupID    int64
		viaPeerID  sql.NullInt64
		clientID   int64
	}
	var cands []candidate
	var lastID int64
	count := 0
	for rows.Next() {
		count++
		var c candidate
		if err := rows.Scan(&c.id, &c.domain, &c.fromNodeID, &c.groupID, &c.viaPeerID, &c.clientID); err == nil {
			cands = append(cands, c)
		}
		if c.id > lastID {
			lastID = c.id
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.Logger.Warn("autofailover: read candidates", "err", err)
		return
	}
	// A skipped row still occupies a place in the page.
	if count < failoverBatch {
		lastID = 0
	}
	ids := make([]int64, 0, len(cands))
	for _, c := range cands {
		if !c.viaPeerID.Valid {
			ids = append(ids, c.id)
		}
	}
	plans := ResolveFailoverPlacements(ctx, s.DB, ids)
	movedByDest := map[int64]int{}
	for _, c := range cands {
		select {
		case <-ctx.Done():
			return
		default:
		}
		// Even a route that cannot move must yield to later IDs next tick.
		s.failoverCursor.Store(c.id)
		if c.viaPeerID.Valid {
			// Tunneled routes can't follow - their wg-tun0 is on the
			// dead node. Surface via webhook so the operator can act.
			s.Logger.Warn("autofailover: route bound to tunnel, skipping",
				"route_id", c.id, "domain", c.domain, "from_node", c.fromNodeID)
			if s.Webhooks != nil {
				s.Webhooks.Emit(ctx, "route.failover.skipped", map[string]any{
					"route_id": c.id, "domain": c.domain, "node_id": c.fromNodeID,
					"reason": "bound to WG tunnel which lives on the failed node",
				})
			}
			if s.Notifier != nil {
				s.Notifier.Notify(ctx, c.clientID,
					"[Hostyt] "+c.domain+" cannot auto-failover",
					"Your route "+c.domain+" lives on a node that went down, and is bound to a WG tunnel "+
						"only available on that node. Manual action required: either re-create the tunnel on "+
						"a different node, or enable HA tunnel mode. The site will stay offline until then.")
			}
			continue
		}

		dest, err := s.failoverRoute(ctx, c.id, c.fromNodeID, c.groupID, plans[c.id])
		if err != nil {
			s.Logger.Warn("autofailover: route not moved", "route_id", c.id, "group_id", c.groupID, "err", err)
			continue
		}
		movedByDest[dest]++
		s.Logger.Info("autofailover moved route", "route_id", c.id, "domain", c.domain,
			"from_node", c.fromNodeID, "to_node", dest)
		if s.Webhooks != nil {
			s.Webhooks.Emit(ctx, "route.failover", map[string]any{
				"route_id": c.id, "domain": c.domain,
				"from_node": c.fromNodeID, "to_node": dest,
			})
		}
		if s.Notifier != nil {
			s.Notifier.Notify(ctx, c.clientID,
				"[Hostyt] "+c.domain+" moved to a backup node",
				"The Caddy node serving your route "+c.domain+" went down. We automatically "+
					"moved your route to a healthy peer in the same group. Your site should be "+
					"reachable again within a minute. No action required.")
		}
	}

	s.failoverCursor.Store(lastID)
	s.autoFailoverStreams(ctx, movedByDest)

	// One push per destination node, not per route - saves N-1 /load calls.
	// Only nodes with committed moves are pushed; counters were settled in
	// each move's transaction. Bounded concurrency so a slow dest node
	// doesn't stall the others.
	gf, gfctx := errgroup.WithContext(ctx)
	gf.SetLimit(reconcileWorkers)
	for destID := range movedByDest {
		destID := destID
		gf.Go(func() error {
			if err := s.pushNodeConfig(gfctx, destID); err != nil {
				s.Logger.Warn("autofailover: push to new home failed", "node_id", destID, "err", err)
			}
			return nil
		})
	}
	_ = gf.Wait()
}

var errNoFailoverPeer = errors.New("no healthy peer with capacity in group")

// A warm copy already occupies its slot.
type FailoverReservations map[int64]int64

func (reserved FailoverReservations) CanMove(ctx context.Context, db *sql.DB, routeID, fromNode, groupID int64, answers *PlacementDNS) (bool, error) {
	dest, claimed, err := failoverDestination(ctx, db, routeID, fromNode, groupID, answers, true, reserved)
	if errors.Is(err, errNoFailoverPeer) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if claimed {
		reserved[dest]++
	}
	return true, nil
}

// LockPlacementNode fences a promotion against a drain when an existing
// assignment means there is no capacity UPDATE to lock the destination.
func LockPlacementNode(ctx context.Context, tx *sql.Tx, id int64) error {
	var found int64
	return tx.QueryRowContext(ctx, `SELECT id FROM caddy_nodes WHERE id = ?
		AND is_enabled = 1 AND is_draining = 0 AND approved_at IS NOT NULL`+store.ForUpdate(), id).Scan(&found)
}

// Prefer warm copies in priority order, then siblings with a free slot in
// load order. Read all candidates before checking placement on the same connection.
func failoverDestination(ctx context.Context, db placementQueries, routeID, fromNode, groupID int64, answers *PlacementDNS, alertDriven bool, reserved FailoverReservations) (int64, bool, error) {
	// Keep the database's load ordering and tie breaks as simulated slots fill.
	load := "n.current_routes"
	args := []any{routeID, fromNode, alertDriven, groupID, groupID}
	if len(reserved) > 0 {
		load = "(n.current_routes + CASE n.id" + strings.Repeat(" WHEN ? THEN ?", len(reserved)) + " ELSE 0 END)"
		for id, count := range reserved {
			args = append(args, id, count)
		}
	}
	//nolint:gosec // Only parameter placeholders are generated.
	rows, err := db.QueryContext(ctx,
		`SELECT n.id, a.node_id IS NOT NULL, n.max_routes - n.current_routes
		   FROM caddy_nodes n
		   LEFT JOIN route_node_assignments a ON a.node_id = n.id AND a.route_id = ?
		  WHERE n.id <> ? AND n.is_enabled = 1 AND n.is_draining = 0 AND n.approved_at IS NOT NULL AND n.health_status = 'healthy'
		    AND (? = 0 OR n.node_group_id = ?)
		    AND (a.node_id IS NOT NULL OR (n.node_group_id = ? AND n.current_routes < n.max_routes))
		  ORDER BY a.node_id IS NULL,
		           CASE WHEN a.node_id IS NULL THEN `+load+` / GREATEST(n.max_routes,1) ELSE 0 END,
		           n.priority DESC, n.id ASC`, args...)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()
	type candidate struct {
		id      int64
		standby bool
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		var free int64
		if err := rows.Scan(&c.id, &c.standby, &free); err != nil {
			return 0, false, err
		}
		if c.standby || reserved[c.id] < free {
			candidates = append(candidates, c)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	for _, c := range candidates {
		err := CheckRoutePlacement(ctx, db, routeID, c.id, alertDriven, answers)
		if errors.Is(err, ErrForeignTunnel) || errors.Is(err, ErrTunnelNotOnNode) {
			continue
		}
		if err != nil {
			return 0, false, err
		}
		tx, live := db.(*sql.Tx)
		if c.standby {
			if live {
				if err := LockPlacementNode(ctx, tx, c.id); errors.Is(err, sql.ErrNoRows) {
					continue
				} else if err != nil {
					return 0, false, err
				}
			}
			return c.id, false, nil
		}
		if !live {
			return c.id, true, nil
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE caddy_nodes SET current_routes = current_routes + 1
			  WHERE id = ? AND node_group_id = ? AND current_routes < max_routes
			    AND is_enabled = 1 AND is_draining = 0 AND approved_at IS NOT NULL AND health_status = 'healthy'`, c.id, groupID)
		if err != nil {
			return 0, false, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, false, err
		}
		if n == 1 {
			return c.id, true, nil
		}
	}
	return 0, false, errNoFailoverPeer
}

// failoverRoute moves one route off fromNode in a single transaction and
// returns its new node. The destination slot is claimed with a conditional
// UPDATE per route: picking a node once and pouring every route onto it is how
// a peer with one free slot used to receive hundreds. The source counter only
// drops once the route row actually moved, so a failed move leaves both
// counters as they were.
func (s *Service) failoverRoute(ctx context.Context, routeID, fromNode, groupID int64, plan FailoverPlacement) (int64, error) {
	return s.moveFailoverRoute(ctx, routeID, fromNode, groupID, plan, false)
}

// Alert failover permits a bound route when the sibling has its HA peer.
func (s *Service) FailoverActiveRoute(ctx context.Context, routeID, fromNode, groupID int64, plan FailoverPlacement) (int64, error) {
	return s.moveFailoverRoute(ctx, routeID, fromNode, groupID, plan, true)
}

func (s *Service) moveFailoverRoute(ctx context.Context, routeID, fromNode, groupID int64, plan FailoverPlacement, alertDriven bool) (int64, error) {
	if plan.Err != nil {
		return 0, plan.Err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	dest, claimed, err := failoverDestination(ctx, tx, routeID, fromNode, groupID, plan.Answers, alertDriven, nil)
	if err != nil {
		return 0, err
	}
	// Conditional on the old node: a concurrent edit or drain that already
	// moved the route must not be overwritten (rollback releases the claim).
	res, err := tx.ExecContext(ctx,
		`UPDATE routes SET caddy_node_id = ?, updated_at = NOW() WHERE id = ? AND caddy_node_id = ?
		  AND (? = 0 OR status = 'active')`, dest, routeID, fromNode, alertDriven)
	if err != nil {
		return 0, fmt.Errorf("route update: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, errors.New("route already moved")
	}
	// Every active_active member keeps its copy, so it serves again on return.
	// Only the anchor moves; the slot stays held.
	var keep int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM route_node_assignments a, node_groups g
		WHERE a.route_id = ? AND a.node_id = ? AND g.id = ? AND g.mode = 'active_active'`,
		routeID, fromNode, groupID).Scan(&keep); err != nil {
		return 0, fmt.Errorf("group mode: %w", err)
	}
	// Keep fan-out assignments in step: a failover group drops the dead node's
	// copy, the new home gets one (a no-op for single-mode routes).
	dropped := int64(0)
	if keep == 0 {
		del, err := tx.ExecContext(ctx,
			`DELETE FROM route_node_assignments WHERE route_id = ? AND node_id = ?`, routeID, fromNode)
		if err != nil {
			return 0, fmt.Errorf("drop assignment: %w", err)
		}
		dropped, _ = del.RowsAffected()
	}
	if (keep > 0 || dropped == 1) && claimed {
		if _, err := tx.ExecContext(ctx,
			store.InsertOrIgnore()+" INTO route_node_assignments (route_id, node_id) VALUES (?, ?)",
			routeID, dest); err != nil {
			return 0, fmt.Errorf("add assignment: %w", err)
		}
	}
	if keep == 0 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE caddy_nodes SET current_routes = GREATEST(0, current_routes - 1) WHERE id = ?`, fromNode); err != nil {
			return 0, fmt.Errorf("source counter: %w", err)
		}
	}
	if err := s.markPushPending(ctx, tx, fromNode, dest); err != nil {
		return 0, fmt.Errorf("push marker: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return dest, nil
}
