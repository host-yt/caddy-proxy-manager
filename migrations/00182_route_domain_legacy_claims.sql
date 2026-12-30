-- +goose Up
-- +goose StatementBegin
-- Keep the upgrade decision available for operator review.
CREATE TABLE IF NOT EXISTS route_domain_legacy_claims (
    route_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
    prior_status VARCHAR(32) NOT NULL,
    proof_reset TINYINT NOT NULL,
    CONSTRAINT fk_domain_legacy_route FOREIGN KEY (route_id) REFERENCES routes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- +goose StatementEnd

-- +goose StatementBegin
-- Later platform routes also have empty tokens.
-- In v1.2.1 an incremental HTTP push could leave only dns_checked_at.
-- Enabling TLS later recorded neither issuance nor a push, and a failed
-- DNS check could overwrite the successful check. Retain checked routes for review.
INSERT IGNORE INTO route_domain_legacy_claims (route_id, prior_status, proof_reset)
SELECT id, status, CASE
    WHEN (status = 'pending_dns' OR (status = 'disabled' AND disabled_reason = 'service_suspended'))
     AND ssl_enabled = 1 AND dns_checked_at IS NULL AND ssl_issued_at IS NULL
     AND last_pushed_at IS NULL AND last_compile_status <> 'ok'
    THEN 1 ELSE 0 END
  FROM routes
 WHERE domain_verified = 1 AND verify_token = ''
   AND created_at <= (SELECT MIN(tstamp) FROM goose_db_version WHERE version_id = 121 AND is_applied = 1);
-- +goose StatementEnd

-- +goose StatementBegin
UPDATE routes
   SET domain_verified = 0, verify_token = LOWER(HEX(RANDOM_BYTES(16))),
       last_error = 'domain ownership not verified'
 WHERE id IN (SELECT route_id FROM route_domain_legacy_claims WHERE proof_reset = 1)
   AND domain_verified = 1 AND verify_token = ''
   AND (status = 'pending_dns' OR (status = 'disabled' AND disabled_reason = 'service_suspended'))
   AND ssl_enabled = 1 AND dns_checked_at IS NULL AND ssl_issued_at IS NULL
   AND last_pushed_at IS NULL AND last_compile_status <> 'ok';
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Downgrade cannot establish ownership.
DROP TABLE IF EXISTS route_domain_legacy_claims;
-- +goose StatementEnd
