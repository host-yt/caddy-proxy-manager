-- +goose Up
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig187_up;
CREATE PROCEDURE hpg_mig187_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='trust_generation') THEN
        -- Older links do not record the destination address.
        UPDATE password_resets SET used_at = CURRENT_TIMESTAMP WHERE used_at IS NULL AND expires_at > CURRENT_TIMESTAMP;
        ALTER TABLE users ADD COLUMN trust_generation BIGINT NOT NULL DEFAULT 0;
    END IF;
END;
CALL hpg_mig187_up();
DROP PROCEDURE IF EXISTS hpg_mig187_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig187_down;
CREATE PROCEDURE hpg_mig187_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='trust_generation') THEN
        ALTER TABLE users DROP COLUMN trust_generation;
    END IF;
END;
CALL hpg_mig187_down();
DROP PROCEDURE IF EXISTS hpg_mig187_down;
-- +goose StatementEnd
