-- +goose Up
-- +goose StatementBegin
-- RDP match mode; on listen port 80/443 it shares the HTTP server's listener,
-- and several RDP streams may share one port when their login prefixes
-- differ. share_key is '' for every other stream, so the old uniqueness
-- (one stream per node+port+protocol) still holds for them.
ALTER TABLE stream_routes MODIFY match_mode ENUM('any','sni','http_host','rdp') NOT NULL DEFAULT 'any';
-- +goose StatementEnd
-- +goose StatementBegin
ALTER TABLE stream_routes
  ADD COLUMN share_key VARCHAR(255) NOT NULL DEFAULT '' AFTER match_values,
  ADD UNIQUE KEY uq_stream_port_proto_share (caddy_node_id, listen_port, protocol, share_key),
  DROP KEY uq_stream_port_proto;
-- +goose StatementEnd
-- +goose StatementBegin
-- One row, locked FOR UPDATE while an RDP login prefix is checked and saved:
-- prefixes are unique across all nodes, which no per-row lock can enforce.
CREATE TABLE stream_rdp_lock (
  id TINYINT UNSIGNED NOT NULL,
  PRIMARY KEY (id)
) ENGINE=InnoDB;
-- +goose StatementEnd
-- +goose StatementBegin
INSERT INTO stream_rdp_lock (id) VALUES (1);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS stream_rdp_lock;
-- +goose StatementEnd
-- +goose StatementBegin
-- No stream is deleted. RDP becomes a plain forward; on 80/443 the stream is
-- also disabled, since an enabled plain forward there would take the HTTP
-- port from the sites. Several RDP streams on one port no longer fit the old
-- one-per-port key: the ADD UNIQUE KEY below then fails and the rollback
-- stops, with the rows intact, until the operator removes the extra ones.
UPDATE stream_routes SET status = 'disabled' WHERE match_mode = 'rdp' AND listen_port IN (80, 443);
-- +goose StatementEnd
-- +goose StatementBegin
UPDATE stream_routes SET match_mode = 'any' WHERE match_mode = 'rdp';
-- +goose StatementEnd
-- +goose StatementBegin
ALTER TABLE stream_routes
  ADD UNIQUE KEY uq_stream_port_proto (caddy_node_id, listen_port, protocol),
  DROP KEY uq_stream_port_proto_share,
  DROP COLUMN share_key;
-- +goose StatementEnd
-- +goose StatementBegin
ALTER TABLE stream_routes MODIFY match_mode ENUM('any','sni','http_host') NOT NULL DEFAULT 'any';
-- +goose StatementEnd
