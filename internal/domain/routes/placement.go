package routes

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type placementQueries interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

type routePlacement struct {
	groupID, primary int64
	nodes            []int64
	mode             string
	tunnelPeerIP     string
	peerID           int64
}

func planPlacement(ctx context.Context, db placementQueries, groupID, clientID, peerID int64) (routePlacement, error) {
	p := routePlacement{groupID: groupID, peerID: peerID}
	var err error
	p.primary, p.nodes, p.mode, err = nodePlacement(ctx, db, groupID)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNoNodeFound
	}
	if err != nil {
		return p, fmt.Errorf("node placement: %w", err)
	}
	// A tunnel must be authorized for the client and cover the primary,
	// directly or through its peer group.
	if peerID > 0 {
		if err := db.QueryRowContext(ctx,
			`SELECT COALESCE(p_base.assigned_ip,'') FROM customer_wg_peer p_base
			  WHERE p_base.id = ? AND (p_base.client_id = ? OR ? IN (`+OperatorClientsSQL+`)) AND p_base.status <> 'revoked'
			    AND EXISTS (SELECT 1 FROM customer_wg_peer p_use
			                 WHERE p_use.status <> 'revoked' AND p_use.node_id = ? AND p_use.client_id = p_base.client_id
			                   AND (p_use.id = p_base.id OR
			                        (p_base.peer_group_id IS NOT NULL AND p_use.peer_group_id = p_base.peer_group_id)))`,
			peerID, clientID, clientID, p.primary).Scan(&p.tunnelPeerIP); err != nil {
			return p, ErrTunnelNotOnNode
		}
	}
	return p, nil
}

// PlaceClone assigns a disabled draft like a new route. The source's anchor
// may be full and its assignments may no longer reflect the group's mode.
func (s *Service) PlaceClone(ctx context.Context, tx *sql.Tx, routeID int64, answers *PlacementDNS) error {
	var groupID, clientID, peerID, anchor int64
	var domain string
	if err := tx.QueryRowContext(ctx,
		`SELECT s.node_group_id, s.client_id, COALESCE(r.via_wg_peer_id,0), r.caddy_node_id, r.domain
		 FROM routes r JOIN services s ON s.id=r.service_id WHERE r.id=?`, routeID).
		Scan(&groupID, &clientID, &peerID, &anchor, &domain); err != nil {
		return err
	}
	p, err := planPlacement(ctx, tx, groupID, clientID, peerID)
	if err != nil {
		return err
	}
	if anchor != p.primary {
		if _, err := tx.ExecContext(ctx, "UPDATE routes SET caddy_node_id=? WHERE id=?", p.primary, routeID); err != nil {
			return err
		}
	}
	nodes, err := s.reserveRouteNodes(ctx, tx, routeID, domain, p)
	if err != nil {
		return err
	}
	for _, node := range nodes {
		if err := checkRoutePlacement(ctx, tx, routeID, node, true, answers, newBinding); err != nil {
			return err
		}
	}
	return nil
}

// nodePlacement returns the set of node IDs a route should be deployed to,
// given the service's node_group.mode:
//
//	single        → the lowest-usage enabled+approved node in the group.
//	active_active → every enabled+approved node in the group with capacity.
//	failover      → primary (highest priority enabled+approved+healthy);
//	                warm-secondary (next-highest) tracked for future
//	                promotion. We deploy the route to both so the secondary
//	                can answer immediately; certificate storage is per node
//	                (the shipped image has no shared-storage module), so the
//	                secondary issues its own cert on the first handshake it
//	                serves. See docs/MULTI_NODE.md "Certificates on failover".
//
// Capacity check uses current_routes < max_routes per node.
func nodePlacement(ctx context.Context, db placementQueries, groupID int64) (primary int64, all []int64, mode string, err error) {
	if err := db.QueryRowContext(ctx,
		"SELECT mode FROM node_groups WHERE id = ?", groupID,
	).Scan(&mode); err != nil {
		return 0, nil, "", err
	}

	switch mode {
	case "active_active":
		var rows *sql.Rows
		rows, err = db.QueryContext(ctx,
			`SELECT id FROM caddy_nodes
			 WHERE node_group_id = ? AND is_enabled = 1 AND is_draining = 0 AND approved_at IS NOT NULL
			   AND current_routes < max_routes
			 ORDER BY id ASC`, groupID)
		if err != nil {
			return 0, nil, mode, err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if scanErr := rows.Scan(&id); scanErr == nil {
				all = append(all, id)
			}
		}
		if len(all) == 0 {
			return 0, nil, mode, fmt.Errorf("active_active: no nodes with capacity")
		}
		primary = all[0]
		return

	case "failover":
		var rows *sql.Rows
		rows, err = db.QueryContext(ctx,
			`SELECT id, health_status FROM caddy_nodes
			 WHERE node_group_id = ? AND is_enabled = 1 AND is_draining = 0 AND approved_at IS NOT NULL
			   AND current_routes < max_routes
			 ORDER BY CASE health_status WHEN 'healthy' THEN 0 WHEN 'down' THEN 2 ELSE 1 END,
			          priority DESC, (current_routes / GREATEST(max_routes,1)) ASC, id ASC
			 LIMIT 2`, groupID)
		if err != nil {
			return 0, nil, mode, err
		}
		defer rows.Close()
		var healthy bool
		for rows.Next() {
			var id int64
			var health string
			if err := rows.Scan(&id, &health); err != nil {
				return 0, nil, mode, err
			}
			if healthy && health == "down" {
				continue
			}
			healthy = healthy || health == "healthy"
			all = append(all, id)
		}
		if err := rows.Err(); err != nil {
			return 0, nil, mode, err
		}
		if len(all) == 0 {
			return 0, nil, mode, fmt.Errorf("failover: no nodes with capacity")
		}
		primary = all[0]
		return

	default: // single
		err = db.QueryRowContext(ctx,
			`SELECT id FROM caddy_nodes
			 WHERE node_group_id = ? AND is_enabled = 1 AND is_draining = 0 AND approved_at IS NOT NULL
			   AND current_routes < max_routes
			 ORDER BY (current_routes / GREATEST(max_routes,1)) ASC, priority DESC, id ASC
			 LIMIT 1`, groupID).Scan(&primary)
		if err != nil {
			return 0, nil, mode, err
		}
		return primary, []int64{primary}, mode, nil
	}
}

// claimNodeWithCapacity atomically takes one route slot on some enabled,
// approved node in groupID other than skipID, and returns that node.
//
// The conditional UPDATE is the claim: reading current_routes < max_routes and
// then incrementing in two steps lets concurrent creates hand out the same last
// slot, which is how a node ends up above its max_routes. Candidates are read
// first only to get the preference order; a candidate that lost its slot in the
// meantime simply fails its claim and the next one is tried.
func claimNodeWithCapacity(ctx context.Context, tx *sql.Tx, groupID, skipID int64) (int64, bool) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id FROM caddy_nodes
		  WHERE node_group_id = ? AND id <> ? AND is_enabled = 1 AND is_draining = 0 AND approved_at IS NOT NULL
		    AND current_routes < max_routes
		  ORDER BY (current_routes / GREATEST(max_routes,1)) ASC, priority DESC, id ASC
		  LIMIT 8`, groupID, skipID)
	if err != nil {
		return 0, false
	}
	var candidates []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			candidates = append(candidates, id)
		}
	}
	rows.Close()
	for _, id := range candidates {
		res, err := tx.ExecContext(ctx,
			"UPDATE caddy_nodes SET current_routes = current_routes + 1 WHERE id = ? AND is_enabled = 1 AND is_draining = 0 AND current_routes < max_routes",
			id)
		if err != nil {
			return 0, false
		}
		if n, _ := res.RowsAffected(); n == 1 {
			return id, true
		}
	}
	return 0, false
}
