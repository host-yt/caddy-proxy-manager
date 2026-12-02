-- +goose Up
-- +goose StatementBegin
-- Observed certificate state per route, written by the panel's TLS probe
-- (internal/domain/routes/certprobe.go). Separate from routes so a probe never
-- bumps routes.updated_at or touches routes.status/last_error.
--   fingerprint  hex SHA-256 of the leaf certificate DER
--   domain/node_id  what was probed; a row that no longer matches the route
--                (domain edit, node move) is ignored and re-probed
--   reason       generic cause, safe for tenants; last_error is the detail
--                (with node address), admin-only
--   next_check_at  Go-computed UTC, with exponential backoff on failures
CREATE TABLE IF NOT EXISTS route_certs (
  route_id      BIGINT UNSIGNED NOT NULL PRIMARY KEY,
  domain        VARCHAR(255) NOT NULL,
  node_id       BIGINT UNSIGNED NOT NULL,
  status        VARCHAR(16)  NOT NULL DEFAULT 'pending',
  fingerprint   CHAR(64)     NULL,
  not_after     DATETIME     NULL,
  reason        VARCHAR(64)  NULL,
  last_error    VARCHAR(512) NULL,
  fail_count    INT          NOT NULL DEFAULT 0,
  pending_since DATETIME     NULL,
  checked_at    DATETIME     NULL,
  next_check_at DATETIME     NULL,
  KEY idx_rc_next_check (next_check_at),
  CONSTRAINT fk_rc_route FOREIGN KEY (route_id) REFERENCES routes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS route_certs;
-- +goose StatementEnd
