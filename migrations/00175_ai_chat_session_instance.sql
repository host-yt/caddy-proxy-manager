-- +goose Up
-- +goose StatementBegin
-- Existing conversations keep their IDs and messages. The application
-- assigns a fresh instance ID when it creates a new conversation.
DROP PROCEDURE IF EXISTS hpg_mig175_up;
CREATE PROCEDURE hpg_mig175_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='ai_chat_sessions' AND COLUMN_NAME='instance_id') THEN
        ALTER TABLE ai_chat_sessions ADD COLUMN instance_id CHAR(32) NOT NULL DEFAULT '';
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
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='ai_chat_sessions' AND COLUMN_NAME='instance_id') THEN
        ALTER TABLE ai_chat_sessions DROP COLUMN instance_id;
    END IF;
END;
CALL hpg_mig175_down();
DROP PROCEDURE IF EXISTS hpg_mig175_down;
-- +goose StatementEnd
