-- +goose Up
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig178_up;
CREATE PROCEDURE hpg_mig178_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='email_verifications' AND COLUMN_NAME='email') THEN
        -- Older links have no recorded destination.
        ALTER TABLE email_verifications ADD COLUMN email VARCHAR(255) NULL;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='email_verifications' AND COLUMN_NAME='active_epoch') THEN
        -- NULL identifies signup links. Only active accounts receive an epoch-bound link.
        ALTER TABLE email_verifications ADD COLUMN active_epoch BIGINT NULL;
    END IF;
END;
CALL hpg_mig178_up();
DROP PROCEDURE IF EXISTS hpg_mig178_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig178_down;
CREATE PROCEDURE hpg_mig178_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='email_verifications' AND COLUMN_NAME='active_epoch') THEN
        ALTER TABLE email_verifications DROP COLUMN active_epoch;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='email_verifications' AND COLUMN_NAME='email') THEN
        ALTER TABLE email_verifications DROP COLUMN email;
    END IF;
END;
CALL hpg_mig178_down();
DROP PROCEDURE IF EXISTS hpg_mig178_down;
-- +goose StatementEnd
