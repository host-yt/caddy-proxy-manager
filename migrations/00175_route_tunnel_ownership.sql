-- +goose Up
-- Detach stale links and require an operator to review the affected routes.
UPDATE routes
   SET status = 'disabled', disabled_reason = 'tunnel_unavailable', via_wg_peer_id = NULL
 WHERE via_wg_peer_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM customer_wg_peer p JOIN services s ON s.client_id = p.client_id
     WHERE p.id = routes.via_wg_peer_id AND s.id = routes.service_id
 );
UPDATE routes
   SET status = 'disabled', disabled_reason = 'tunnel_unavailable', sso_via_wg_peer_id = NULL
 WHERE sso_via_wg_peer_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM customer_wg_peer p JOIN services s ON s.client_id = p.client_id
     WHERE p.id = routes.sso_via_wg_peer_id AND s.id = routes.service_id
 );
UPDATE routes
   SET status = 'disabled', disabled_reason = 'tunnel_unavailable', dns_resolver_via_wg_peer_id = NULL
 WHERE dns_resolver_via_wg_peer_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM customer_wg_peer p JOIN services s ON s.client_id = p.client_id
     WHERE p.id = routes.dns_resolver_via_wg_peer_id AND s.id = routes.service_id
 );

-- +goose Down
-- Detached links cannot be restored safely. Keep SQLite's integrity constraints.
SELECT 1;
