package routes

import (
	"context"
	"errors"
	"fmt"
)

// ErrMTLSRoleOutsideRouteCA indicates that the selected role is not on the route's CA.
var ErrMTLSRoleOutsideRouteCA = errors.New("role does not belong to this route's CA")

// CreateMTLSPathRule saves the rule and queues config deployment atomically.
// The first rule needs a push because configs with no rules omit the RBAC check.
func (s *Service) CreateMTLSPathRule(ctx context.Context, routeID int64, pattern string, roleID int64) error {
	if s.DB == nil {
		return errors.New("db unavailable")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	res, err := tx.ExecContext(ctx, `
		INSERT INTO mtls_path_rules (route_id, path_pattern, required_role_id)
		SELECT rt.id, ?, ro.id
		  FROM routes rt JOIN mtls_roles ro ON rt.mtls_ca_id = ro.ca_id
		 WHERE rt.id = ? AND ro.id = ?`, pattern, routeID, roleID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrMTLSRoleOutsideRouteCA
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT caddy_node_id FROM routes WHERE id = ? AND caddy_node_id IS NOT NULL
		UNION
		SELECT node_id FROM route_node_assignments WHERE route_id = ?`, routeID, routeID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var nodes []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		nodes = append(nodes, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if err := s.markPushPending(ctx, tx, nodes...); err != nil {
		return fmt.Errorf("queue config deployment: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, id := range nodes {
		s.bumpDesiredGen(id)
		s.debouncePush(id)
	}
	return nil
}
