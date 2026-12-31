-- +goose Up
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_dns_proxied_up;
CREATE PROCEDURE hpg_dns_proxied_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='routes' AND COLUMN_NAME='dns_proxied') THEN
        ALTER TABLE routes ADD COLUMN dns_proxied TINYINT NOT NULL DEFAULT 0;
    END IF;
END;
CALL hpg_dns_proxied_up();
DROP PROCEDURE IF EXISTS hpg_dns_proxied_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_dns_proxied_down;
CREATE PROCEDURE hpg_dns_proxied_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='routes' AND COLUMN_NAME='dns_proxied') THEN
        ALTER TABLE routes DROP COLUMN dns_proxied;
    END IF;
END;
CALL hpg_dns_proxied_down();
DROP PROCEDURE IF EXISTS hpg_dns_proxied_down;
-- +goose StatementEnd
