-- +goose Up
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig188_up;
CREATE PROCEDURE hpg_mig188_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='signup_pending') THEN
        ALTER TABLE users ADD COLUMN signup_pending TINYINT NOT NULL DEFAULT 0;
    END IF;
END;
CALL hpg_mig188_up();
DROP PROCEDURE IF EXISTS hpg_mig188_up;
-- +goose StatementEnd

-- Preserve the previous renewal rule, including expired and pre-00178
-- signup links. Epoch-bound links only verify an existing mailbox.
UPDATE users SET signup_pending = 1
 WHERE role = 'client' AND is_active = 0 AND email_verified = 0
   AND EXISTS (SELECT 1 FROM email_verifications
                WHERE user_id = users.id AND active_epoch IS NULL AND used_at IS NULL);

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig188_down;
CREATE PROCEDURE hpg_mig188_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='signup_pending') THEN
        ALTER TABLE users DROP COLUMN signup_pending;
    END IF;
END;
CALL hpg_mig188_down();
DROP PROCEDURE IF EXISTS hpg_mig188_down;
-- +goose StatementEnd
