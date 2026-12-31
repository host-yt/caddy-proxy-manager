-- +goose Up
-- +goose StatementBegin
CREATE TABLE route_certs_per_node (
  route_id      BIGINT UNSIGNED NOT NULL,
  domain        VARCHAR(255) NOT NULL,
  node_id       BIGINT UNSIGNED NOT NULL,
  status        VARCHAR(16) NOT NULL DEFAULT 'pending',
  fingerprint   CHAR(64) NULL,
  not_after     DATETIME NULL,
  reason        VARCHAR(64) NULL,
  last_error    VARCHAR(512) NULL,
  fail_count    INT NOT NULL DEFAULT 0,
  pending_since DATETIME NULL,
  checked_at    DATETIME NULL,
  next_check_at DATETIME NULL,
  PRIMARY KEY (route_id, node_id),
  KEY idx_rc_node_next_check (next_check_at),
  CONSTRAINT fk_rc_node_route FOREIGN KEY (route_id) REFERENCES routes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- +goose StatementEnd

INSERT INTO route_certs_per_node
  (route_id, domain, node_id, status, fingerprint, not_after, reason, last_error,
   fail_count, pending_since, checked_at, next_check_at)
SELECT route_id, domain, node_id, status, fingerprint, not_after, reason, last_error,
       fail_count, pending_since, checked_at, next_check_at
FROM route_certs;

ALTER TABLE route_certs RENAME TO route_certs_previous;
ALTER TABLE route_certs_per_node RENAME TO route_certs;
DROP TABLE route_certs_previous;

-- +goose Down
-- +goose StatementBegin
CREATE TABLE route_certs_primary (
  route_id      BIGINT UNSIGNED NOT NULL PRIMARY KEY,
  domain        VARCHAR(255) NOT NULL,
  node_id       BIGINT UNSIGNED NOT NULL,
  status        VARCHAR(16) NOT NULL DEFAULT 'pending',
  fingerprint   CHAR(64) NULL,
  not_after     DATETIME NULL,
  reason        VARCHAR(64) NULL,
  last_error    VARCHAR(512) NULL,
  fail_count    INT NOT NULL DEFAULT 0,
  pending_since DATETIME NULL,
  checked_at    DATETIME NULL,
  next_check_at DATETIME NULL,
  KEY idx_rc_next_check (next_check_at),
  CONSTRAINT fk_rc_route FOREIGN KEY (route_id) REFERENCES routes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- +goose StatementEnd

INSERT INTO route_certs_primary
  (route_id, domain, node_id, status, fingerprint, not_after, reason, last_error,
   fail_count, pending_since, checked_at, next_check_at)
SELECT c.route_id, c.domain, c.node_id, c.status, c.fingerprint, c.not_after, c.reason, c.last_error,
       c.fail_count, c.pending_since, c.checked_at, c.next_check_at
FROM route_certs c JOIN routes r ON r.id = c.route_id AND r.caddy_node_id = c.node_id;

ALTER TABLE route_certs RENAME TO route_certs_previous;
ALTER TABLE route_certs_primary RENAME TO route_certs;
DROP TABLE route_certs_previous;
