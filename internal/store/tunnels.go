package store

// RouteTunnelPeer matches the route's bound peer (or a member of its HA
// group) on the destination node. Callers pass trusted SQL column expressions
// or placeholders. Only the destination member must be live: revoking one HA
// member does not revoke the other members.
func RouteTunnelPeer(base, peer, clientID, nodeID string) string {
	return base + ".client_id = " + clientID + " AND " +
		peer + ".client_id = " + base + ".client_id AND " +
		peer + ".node_id = " + nodeID + " AND " +
		peer + ".status <> 'revoked' AND (" +
		peer + ".id = " + base + ".id OR " +
		peer + ".peer_group_id = " + base + ".peer_group_id)"
}
