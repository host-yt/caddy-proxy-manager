-- +goose Up
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig184_up;
CREATE PROCEDURE hpg_mig184_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='clients' AND COLUMN_NAME='ai_chat_enabled') THEN
        ALTER TABLE clients ADD COLUMN ai_chat_enabled TINYINT(1) NOT NULL DEFAULT 1;
    END IF;
END;
CALL hpg_mig184_up();
DROP PROCEDURE IF EXISTS hpg_mig184_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig184_down;
CREATE PROCEDURE hpg_mig184_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='clients' AND COLUMN_NAME='ai_chat_enabled') THEN
        ALTER TABLE clients DROP COLUMN ai_chat_enabled;
    END IF;
END;
CALL hpg_mig184_down();
DROP PROCEDURE IF EXISTS hpg_mig184_down;
-- +goose StatementEnd
