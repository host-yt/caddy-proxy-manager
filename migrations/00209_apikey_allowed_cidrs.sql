-- +goose Up
-- +goose StatementBegin
-- Comma-separated CIDRs a key may be used from. Empty = any address.
DROP PROCEDURE IF EXISTS hpg_apikey_cidrs_up;
CREATE PROCEDURE hpg_apikey_cidrs_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='api_keys' AND COLUMN_NAME='allowed_cidrs') THEN
        ALTER TABLE api_keys ADD COLUMN allowed_cidrs VARCHAR(2048) NOT NULL DEFAULT '';
    END IF;
END;
CALL hpg_apikey_cidrs_up();
DROP PROCEDURE IF EXISTS hpg_apikey_cidrs_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_apikey_cidrs_down;
CREATE PROCEDURE hpg_apikey_cidrs_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='api_keys' AND COLUMN_NAME='allowed_cidrs') THEN
        ALTER TABLE api_keys DROP COLUMN allowed_cidrs;
    END IF;
END;
CALL hpg_apikey_cidrs_down();
DROP PROCEDURE IF EXISTS hpg_apikey_cidrs_down;
-- +goose StatementEnd
