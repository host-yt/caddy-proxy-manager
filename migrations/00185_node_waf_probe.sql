-- +goose Up
-- +goose StatementBegin
-- The search cursor holds a candidate digest and two prefix lengths only.
DROP PROCEDURE IF EXISTS hpg_mig185_up;
CREATE PROCEDURE hpg_mig185_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='node_push_pending' AND COLUMN_NAME='waf_probe') THEN
        ALTER TABLE node_push_pending ADD COLUMN waf_probe TEXT NULL;
    END IF;
END;
CALL hpg_mig185_up();
DROP PROCEDURE IF EXISTS hpg_mig185_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig185_down;
CREATE PROCEDURE hpg_mig185_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='node_push_pending' AND COLUMN_NAME='waf_probe') THEN
        ALTER TABLE node_push_pending DROP COLUMN waf_probe;
    END IF;
END;
CALL hpg_mig185_down();
DROP PROCEDURE IF EXISTS hpg_mig185_down;
-- +goose StatementEnd
