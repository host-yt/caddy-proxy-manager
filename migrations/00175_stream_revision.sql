-- +goose Up
-- +goose StatementBegin
-- Bumped on every stream edit; the push-time quarantine compares it so a
-- stream fixed after its config was rendered is not parked by a stale verdict.
DROP PROCEDURE IF EXISTS hpg_mig175_up;
CREATE PROCEDURE hpg_mig175_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='stream_routes' AND COLUMN_NAME='revision') THEN
        ALTER TABLE stream_routes ADD COLUMN revision BIGINT UNSIGNED NOT NULL DEFAULT 0;
    END IF;
END;
CALL hpg_mig175_up();
DROP PROCEDURE IF EXISTS hpg_mig175_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig175_down;
CREATE PROCEDURE hpg_mig175_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='stream_routes' AND COLUMN_NAME='revision') THEN
        ALTER TABLE stream_routes DROP COLUMN revision;
    END IF;
END;
CALL hpg_mig175_down();
DROP PROCEDURE IF EXISTS hpg_mig175_down;
-- +goose StatementEnd
