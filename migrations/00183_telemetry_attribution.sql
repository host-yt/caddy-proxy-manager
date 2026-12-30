-- +goose Up
-- +goose StatementBegin
-- Historical events have no reliable source node.
DROP PROCEDURE IF EXISTS hpg_mig183_up;
CREATE PROCEDURE hpg_mig183_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='waf_events' AND COLUMN_NAME='node_id') THEN
        ALTER TABLE waf_events ADD COLUMN node_id BIGINT UNSIGNED NULL;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='waf_events' AND INDEX_NAME='idx_waf_node_route_id') THEN
        ALTER TABLE waf_events ADD KEY idx_waf_node_route_id (node_id, route_id, id);
    END IF;
END;
CALL hpg_mig183_up();
DROP PROCEDURE IF EXISTS hpg_mig183_up;
-- +goose StatementEnd

-- +goose StatementBegin
UPDATE waf_events SET ts = created_at WHERE ts > CURRENT_TIMESTAMP AND ts > created_at;
-- +goose StatementEnd
-- +goose StatementBegin
UPDATE host_access_log SET uri = SUBSTRING_INDEX(uri, '?', 1) WHERE uri LIKE '/auth/%?%';
-- +goose StatementEnd
-- +goose StatementBegin
UPDATE waf_events SET uri = SUBSTRING_INDEX(uri, '?', 1) WHERE uri LIKE '/auth/%?%';
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig183_down;
CREATE PROCEDURE hpg_mig183_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.STATISTICS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='waf_events' AND INDEX_NAME='idx_waf_node_route_id') THEN
        ALTER TABLE waf_events DROP KEY idx_waf_node_route_id;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='waf_events' AND COLUMN_NAME='node_id') THEN
        ALTER TABLE waf_events DROP COLUMN node_id;
    END IF;
END;
CALL hpg_mig183_down();
DROP PROCEDURE IF EXISTS hpg_mig183_down;
-- +goose StatementEnd
