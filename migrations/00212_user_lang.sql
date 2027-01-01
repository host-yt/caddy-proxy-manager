-- +goose Up
-- +goose StatementBegin
-- Language for e-mails sent without the reader's request. Empty = unknown.
DROP PROCEDURE IF EXISTS hpg_mig212_up;
CREATE PROCEDURE hpg_mig212_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='lang') THEN
        ALTER TABLE users ADD COLUMN lang VARCHAR(8) NOT NULL DEFAULT '';
    END IF;
END;
CALL hpg_mig212_up();
DROP PROCEDURE IF EXISTS hpg_mig212_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig212_down;
CREATE PROCEDURE hpg_mig212_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='lang') THEN
        ALTER TABLE users DROP COLUMN lang;
    END IF;
END;
CALL hpg_mig212_down();
DROP PROCEDURE IF EXISTS hpg_mig212_down;
-- +goose StatementEnd
