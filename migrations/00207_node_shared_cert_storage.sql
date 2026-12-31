-- +goose Up
-- +goose StatementBegin
-- Opt-in per node: the pushed config points Caddy at the shared certificate
-- store (settings certstore.*). Needs the edge image with the redis module.
DROP PROCEDURE IF EXISTS hpg_mig206_up;
CREATE PROCEDURE hpg_mig206_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='caddy_nodes' AND COLUMN_NAME='shared_cert_storage') THEN
        ALTER TABLE caddy_nodes ADD COLUMN shared_cert_storage TINYINT NOT NULL DEFAULT 0;
    END IF;
END;
CALL hpg_mig206_up();
DROP PROCEDURE IF EXISTS hpg_mig206_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig206_down;
CREATE PROCEDURE hpg_mig206_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='caddy_nodes' AND COLUMN_NAME='shared_cert_storage') THEN
        ALTER TABLE caddy_nodes DROP COLUMN shared_cert_storage;
    END IF;
END;
CALL hpg_mig206_down();
DROP PROCEDURE IF EXISTS hpg_mig206_down;
-- +goose StatementEnd
