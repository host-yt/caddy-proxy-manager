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

-- +goose Down
-- +goose StatementBegin
-- On its own port an RDP stream degrades to a plain forward; on 80/443 no
-- other mode may hold the port, so those streams are removed.
UPDATE stream_routes SET match_mode = 'any' WHERE match_mode = 'rdp' AND listen_port NOT IN (80, 443);
-- +goose StatementEnd
-- +goose StatementBegin
DELETE FROM stream_routes WHERE match_mode = 'rdp';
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
