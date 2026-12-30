-- +goose Up
-- +goose StatementBegin
-- Leave old rows NULL. Password-assisted assertions also set last_used_at.
DROP PROCEDURE IF EXISTS hpg_mig191_up;
CREATE PROCEDURE hpg_mig191_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='webauthn_credentials' AND COLUMN_NAME='last_passwordless_at') THEN
        ALTER TABLE webauthn_credentials ADD COLUMN last_passwordless_at DATETIME NULL;
    END IF;
END;
CALL hpg_mig191_up();
DROP PROCEDURE IF EXISTS hpg_mig191_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig191_down;
CREATE PROCEDURE hpg_mig191_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='webauthn_credentials' AND COLUMN_NAME='last_passwordless_at') THEN
        ALTER TABLE webauthn_credentials DROP COLUMN last_passwordless_at;
    END IF;
END;
CALL hpg_mig191_down();
DROP PROCEDURE IF EXISTS hpg_mig191_down;
-- +goose StatementEnd
