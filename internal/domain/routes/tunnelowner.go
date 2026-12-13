package routes

import (
	"context"
	"database/sql"
	"net/netip"
	"strings"
)

// Customer tunnel addresses are allocated per node: the same address can
// belong to different clients on different nodes. A client may edit the
// backend_ip of its own self-service (npm) service, and a node reaches every
// customer peer it hosts, so that address must never be another client's
// tunnel peer on the node that serves it.

// nodeTunnelOwners maps each customer peer address on the node to its client.
// Revoked peers count: their address stays allocated until the node drops it.
func nodeTunnelOwners(ctx context.Context, db *sql.DB, nodeID int64) (map[netip.Addr]int64, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT assigned_ip, client_id FROM customer_wg_peer WHERE node_id = ?`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	owners := map[netip.Addr]int64{}
	for rows.Next() {
		var ip sql.NullString
		var client int64
		if err := rows.Scan(&ip, &client); err != nil {
			return nil, err
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(ip.String)); err == nil {
			owners[a.Unmap()] = client
		}
	}
	return owners, rows.Err()
}

// foreignTunnelBackend reports whether backend is a tunnel peer address owned
// by a client other than clientID. "::ffff:a.b.c.d" compares as a.b.c.d.
func foreignTunnelBackend(owners map[netip.Addr]int64, backend string, clientID int64) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(backend))
	if err != nil {
		return false
	}
	owner, ok := owners[a.Unmap()]
	return ok && owner != clientID
}

// ServiceBackendIsForeignTunnel is the save-time form of the emission check:
// true when backend is another client's tunnel peer on any node that serves,
// or may be placed to serve, the service.
func ServiceBackendIsForeignTunnel(ctx context.Context, db *sql.DB, serviceID, clientID int64, backend string) (bool, error) {
	// Listed first and closed: SQLite has a single connection.
	nodes, err := serviceCandidateNodes(ctx, db, serviceID)
	if err != nil {
		return false, err
	}
	for _, n := range nodes {
		owners, err := nodeTunnelOwners(ctx, db, n)
		if err != nil {
			return false, err
		}
		if foreignTunnelBackend(owners, backend, clientID) {
			return true, nil
		}
	}
	return false, nil
}

// serviceCandidateNodes lists the nodes of the service's node group plus every
// node its routes are placed or fanned out on.
func serviceCandidateNodes(ctx context.Context, db *sql.DB, serviceID int64) ([]int64, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT n.id FROM caddy_nodes n JOIN services sv ON sv.node_group_id = n.node_group_id WHERE sv.id = ?
		 UNION SELECT caddy_node_id FROM routes WHERE service_id = ? AND caddy_node_id IS NOT NULL
		 UNION SELECT rna.node_id FROM route_node_assignments rna
		   JOIN routes r ON r.id = rna.route_id WHERE r.service_id = ?`,
		serviceID, serviceID, serviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var nodes []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		nodes = append(nodes, id)
	}
	return nodes, rows.Err()
}
