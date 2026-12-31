-- +goose Up
-- +goose StatementBegin
-- Dashboards read the last day or week across all routes. The primary key
-- starts with route_id, so each view scanned the whole traffic history.
-- Covering: without the counters each row costs a random read, which is slower
-- than the scan on a table larger than the buffer pool.
DROP PROCEDURE IF EXISTS hpg_mig205_up;
CREATE PROCEDURE hpg_mig205_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='log_rollups' AND INDEX_NAME='idx_lr_bucket') THEN
        ALTER TABLE log_rollups ADD KEY idx_lr_bucket (bucket_start, route_id, requests, errors_4xx, errors_5xx, bytes_resp, bytes_req);
    END IF;
END;
CALL hpg_mig205_up();
DROP PROCEDURE IF EXISTS hpg_mig205_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig205_down;
CREATE PROCEDURE hpg_mig205_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.STATISTICS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='log_rollups' AND INDEX_NAME='idx_lr_bucket') THEN
        ALTER TABLE log_rollups DROP KEY idx_lr_bucket;
    END IF;
END;
CALL hpg_mig205_down();
DROP PROCEDURE IF EXISTS hpg_mig205_down;
-- +goose StatementEnd
