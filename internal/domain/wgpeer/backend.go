package wgpeer

import (
	"context"
	"database/sql"
	"net"
)

// ServiceBackendConflicts checks the nodes that can serve a service, including
// placements outside its current node group. Customer tunnel IPs are scoped
// to a node: multiple nodes can allocate the same address to different clients.
func ServiceBackendConflicts(ctx context.Context, db *sql.DB, serviceID, clientID int64, ip net.IP) (bool, error) {
	var conflicts bool
	err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM customer_wg_peer p
			WHERE p.assigned_ip = ? AND p.client_id <> ?
			  AND p.node_id IN (
				SELECT n.id FROM caddy_nodes n JOIN services s ON s.node_group_id = n.node_group_id WHERE s.id = ?
				UNION SELECT caddy_node_id FROM routes WHERE service_id = ? AND status <> 'deleted'
				UNION SELECT a.node_id FROM route_node_assignments a
				      JOIN routes r ON r.id = a.route_id WHERE r.service_id = ? AND r.status <> 'deleted'
				UNION SELECT caddy_node_id FROM stream_routes WHERE service_id = ?
			  )
		)`, ip.String(), clientID, serviceID, serviceID, serviceID, serviceID).Scan(&conflicts)
	return conflicts, err
}

// BackendOwners loads the address claims for a node. Revoked peers retain
// their allocations, and removing a peer from the node is asynchronous.
func BackendOwners(ctx context.Context, db *sql.DB, nodeID int64) (map[string]int64, error) {
	rows, err := db.QueryContext(ctx, `SELECT assigned_ip, client_id FROM customer_wg_peer WHERE node_id = ?`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	owners := map[string]int64{}
	for rows.Next() {
		var address string
		var owner int64
		if err := rows.Scan(&address, &owner); err != nil {
			return nil, err
		}
		owners[address] = owner
	}
	return owners, rows.Err()
}

// ForeignBackend compares parsed IPs using the allocator's canonical format.
func ForeignBackend(owners map[string]int64, backend string, clientID int64) bool {
	ip := net.ParseIP(backend)
	if ip == nil {
		return false
	}
	owner, managed := owners[ip.String()]
	return managed && owner != clientID
}
