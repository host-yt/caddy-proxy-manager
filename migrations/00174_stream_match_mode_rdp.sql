-- +goose Up
-- +goose StatementBegin
-- RDP match mode; on listen port 80/443 it shares the HTTP server's listener.
ALTER TABLE stream_routes MODIFY match_mode ENUM('any','sni','http_host','rdp') NOT NULL DEFAULT 'any';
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
ALTER TABLE stream_routes MODIFY match_mode ENUM('any','sni','http_host') NOT NULL DEFAULT 'any';
-- +goose StatementEnd
