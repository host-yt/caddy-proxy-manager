-- +goose Up
-- No route foreign key because the current owner may be unrelated.
CREATE TABLE IF NOT EXISTS telemetry_quarantine (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    kind VARCHAR(8) NOT NULL,
    node_id BIGINT NOT NULL,
    source_hash CHAR(64) NOT NULL,
    host TEXT NOT NULL,
    payload LONGTEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- +goose Down
DROP TABLE IF EXISTS telemetry_quarantine;
