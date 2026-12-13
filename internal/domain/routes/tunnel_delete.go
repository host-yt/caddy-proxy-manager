package routes

import (
	"context"
	"database/sql"
	"errors"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// DeleteTunnel detaches dependent routes before deleting a peer. A route must
// be reviewed before it can serve again without its configured tunnel.
func (s *Service) DeleteTunnel(ctx context.Context, peerID int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var id int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM customer_wg_peer WHERE id = ?`+store.ForUpdate(), peerID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	const boundRoutes = `SELECT id, caddy_node_id FROM routes
		WHERE via_wg_peer_id = ? OR sso_via_wg_peer_id = ? OR dns_resolver_via_wg_peer_id = ?`
	rows, err := tx.QueryContext(ctx, `WITH affected AS (`+boundRoutes+`)
		SELECT caddy_node_id FROM affected
		UNION SELECT rna.node_id FROM route_node_assignments rna JOIN affected a ON a.id = rna.route_id`, id, id, id)
	if err != nil {
		return err
	}
	var nodes []int64
	for rows.Next() {
		var nodeID int64
		if err := rows.Scan(&nodeID); err != nil {
			rows.Close()
			return err
		}
		nodes = append(nodes, nodeID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	if _, err := tx.ExecContext(ctx, `UPDATE routes SET status = 'disabled',
		disabled_reason = 'tunnel_unavailable', updated_at = NOW(),
		via_wg_peer_id = CASE WHEN via_wg_peer_id = ? THEN NULL ELSE via_wg_peer_id END,
		sso_via_wg_peer_id = CASE WHEN sso_via_wg_peer_id = ? THEN NULL ELSE sso_via_wg_peer_id END,
		dns_resolver_via_wg_peer_id = CASE WHEN dns_resolver_via_wg_peer_id = ? THEN NULL ELSE dns_resolver_via_wg_peer_id END
		WHERE via_wg_peer_id = ? OR sso_via_wg_peer_id = ? OR dns_resolver_via_wg_peer_id = ?`, id, id, id, id, id, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM customer_wg_peer WHERE id = ?`, id); err != nil {
		return err
	}
	if err := s.markPushPending(ctx, tx, nodes...); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, nodeID := range nodes {
		s.SchedulePush(nodeID)
	}
	return nil
}
