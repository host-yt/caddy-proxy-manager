-- +goose Up
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig189_up;
CREATE PROCEDURE hpg_mig189_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='routes' AND COLUMN_NAME='telemetry_since') THEN
        ALTER TABLE routes ADD COLUMN telemetry_since DATETIME NULL;
    END IF;
END;
CALL hpg_mig189_up();
DROP PROCEDURE IF EXISTS hpg_mig189_up;
-- +goose StatementEnd

-- Creation time cannot prove who held a hostname before this upgrade.
UPDATE routes SET telemetry_since = CURRENT_TIMESTAMP WHERE telemetry_since IS NULL;

-- A released matcher can fall back to an older route on the same host or wildcard.
CREATE TABLE IF NOT EXISTS telemetry_host_cutoffs (
    host VARCHAR(255) NOT NULL,
    path_prefix VARCHAR(255) NOT NULL,
    segment_only TINYINT NOT NULL,
    released_at DATETIME NOT NULL,
    PRIMARY KEY (host, path_prefix, segment_only)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- +goose Down
DROP TRIGGER IF EXISTS telemetry_route_update;
DROP TRIGGER IF EXISTS telemetry_route_delete;
DROP TRIGGER IF EXISTS telemetry_peer_update;
DROP TRIGGER IF EXISTS telemetry_peer_delete;
DROP TABLE IF EXISTS telemetry_host_cutoffs;
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig189_down;
CREATE PROCEDURE hpg_mig189_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='routes' AND COLUMN_NAME='telemetry_since') THEN
        ALTER TABLE routes DROP COLUMN telemetry_since;
    END IF;
END;
CALL hpg_mig189_down();
DROP PROCEDURE IF EXISTS hpg_mig189_down;
-- +goose StatementEnd
