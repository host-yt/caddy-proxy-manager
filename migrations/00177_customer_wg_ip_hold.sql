-- +goose Up
-- +goose StatementBegin
-- A deleted peer's address becomes reusable once a full config built after
-- the deletion has reached the node.
CREATE TABLE IF NOT EXISTS customer_wg_ip_hold (
  node_id     BIGINT UNSIGNED NOT NULL,
  assigned_ip VARCHAR(64) NOT NULL,
  release_seq BIGINT NOT NULL,
  PRIMARY KEY (node_id, assigned_ip),
  CONSTRAINT fk_wg_hold_push FOREIGN KEY (node_id) REFERENCES node_push_pending(node_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS customer_wg_ip_hold;
-- +goose StatementEnd
