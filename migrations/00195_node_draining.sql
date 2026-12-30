-- +goose Up
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_node_drain_up;
CREATE PROCEDURE hpg_node_drain_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='caddy_nodes' AND COLUMN_NAME='is_draining') THEN
        ALTER TABLE caddy_nodes ADD COLUMN is_draining TINYINT NOT NULL DEFAULT 0;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='caddy_nodes' AND COLUMN_NAME='migration_phase') THEN
        ALTER TABLE caddy_nodes ADD COLUMN migration_phase VARCHAR(16) NULL;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='caddy_nodes' AND COLUMN_NAME='migration_targets') THEN
        ALTER TABLE caddy_nodes ADD COLUMN migration_targets TEXT NULL;
    END IF;
END;
CALL hpg_node_drain_up();
DROP PROCEDURE IF EXISTS hpg_node_drain_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_node_drain_down;
CREATE PROCEDURE hpg_node_drain_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='caddy_nodes' AND COLUMN_NAME='migration_targets') THEN
        ALTER TABLE caddy_nodes DROP COLUMN migration_targets;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='caddy_nodes' AND COLUMN_NAME='migration_phase') THEN
        ALTER TABLE caddy_nodes DROP COLUMN migration_phase;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='caddy_nodes' AND COLUMN_NAME='is_draining') THEN
        ALTER TABLE caddy_nodes DROP COLUMN is_draining;
    END IF;
END;
CALL hpg_node_drain_down();
DROP PROCEDURE IF EXISTS hpg_node_drain_down;
-- +goose StatementEnd
