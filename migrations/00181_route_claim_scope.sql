-- +goose Up
-- +goose StatementBegin
-- Transaction locks shared by primary and alias claims, including hosts
-- with no primary route. Buckets are populated on demand.
CREATE TABLE IF NOT EXISTS route_claim_locks (
    bucket INT NOT NULL PRIMARY KEY
) ENGINE=InnoDB;
-- +goose StatementEnd

-- +goose StatementBegin
-- Pending claims belong to a service. Only proven routes share a global key.
DROP PROCEDURE IF EXISTS hpg_mig181_up;
CREATE PROCEDURE hpg_mig181_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='routes' AND COLUMN_NAME='claim_scope') THEN
        ALTER TABLE routes
            ADD COLUMN claim_scope BIGINT UNSIGNED GENERATED ALWAYS AS
                (CASE WHEN domain_verified = 1 THEN 0 ELSE service_id END) VIRTUAL,
            ADD UNIQUE KEY uq_route_claim (domain, path_prefix, claim_scope),
            DROP INDEX uq_route_domain_path;
    END IF;
END;
CALL hpg_mig181_up();
DROP PROCEDURE hpg_mig181_up;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Require competing claims to be resolved before downgrade.
ALTER TABLE routes
    ADD UNIQUE KEY uq_route_domain_path (domain, path_prefix),
    DROP INDEX uq_route_claim,
    DROP COLUMN claim_scope;
-- +goose StatementEnd
-- +goose StatementBegin
DROP TABLE IF EXISTS route_claim_locks;
-- +goose StatementEnd
