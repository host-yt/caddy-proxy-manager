-- +goose Up
-- Global matcher cutoffs cannot prove which node used to serve a request.
-- Keep the last release per node even after a route or assignment disappears.
CREATE TABLE IF NOT EXISTS telemetry_node_releases (
    node_id BIGINT UNSIGNED NOT NULL,
    host VARCHAR(255) NOT NULL,
    path_prefix VARCHAR(255) NOT NULL,
    segment_only TINYINT NOT NULL,
    released_at DATETIME NOT NULL,
    PRIMARY KEY (node_id, host, path_prefix, segment_only)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- +goose Down
DROP TRIGGER IF EXISTS telemetry_node_route_update;
DROP TRIGGER IF EXISTS telemetry_node_route_delete;
DROP TRIGGER IF EXISTS telemetry_node_peer_update;
DROP TRIGGER IF EXISTS telemetry_node_peer_delete;
DROP TABLE IF EXISTS telemetry_node_releases;
