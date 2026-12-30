-- +goose Up
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig179_up;
CREATE PROCEDURE hpg_mig179_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='session_binding') THEN
        ALTER TABLE users ADD COLUMN session_binding CHAR(32) NULL;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='routes' AND COLUMN_NAME='route_binding') THEN
        ALTER TABLE routes ADD COLUMN route_binding CHAR(32) NOT NULL DEFAULT '';
    END IF;
END;
CALL hpg_mig179_up();
DROP PROCEDURE IF EXISTS hpg_mig179_up;
-- +goose StatementEnd

-- Keep enforcement enabled when the selected CA no longer exists.
UPDATE routes SET mtls_ca_id = NULL
 WHERE mtls_ca_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM mtls_cas WHERE id = routes.mtls_ca_id);

DELETE FROM route_basic_auth_users
 WHERE NOT EXISTS (SELECT 1 FROM routes WHERE id = route_basic_auth_users.route_id);
DELETE FROM route_alias_legacy_claims
 WHERE NOT EXISTS (SELECT 1 FROM routes WHERE id = route_alias_legacy_claims.route_id);
DELETE FROM email_verifications
 WHERE NOT EXISTS (SELECT 1 FROM users WHERE id = email_verifications.user_id);
UPDATE manual_certs SET route_id = NULL
 WHERE route_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM routes WHERE id = manual_certs.route_id);

-- Fan-out assignments can include the anchor, which consumes only one slot.
UPDATE caddy_nodes SET current_routes =
    (SELECT COUNT(*) FROM routes r WHERE r.caddy_node_id = caddy_nodes.id) +
    (SELECT COUNT(*) FROM route_node_assignments a JOIN routes r ON r.id = a.route_id
      WHERE a.node_id = caddy_nodes.id AND (r.caddy_node_id IS NULL OR r.caddy_node_id <> a.node_id));

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig179_down;
CREATE PROCEDURE hpg_mig179_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='routes' AND COLUMN_NAME='route_binding') THEN
        ALTER TABLE routes DROP COLUMN route_binding;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='session_binding') THEN
        ALTER TABLE users DROP COLUMN session_binding;
    END IF;
END;
CALL hpg_mig179_down();
DROP PROCEDURE IF EXISTS hpg_mig179_down;
-- +goose StatementEnd
