-- +goose Up
-- +goose StatementBegin
-- Until 1.18.0 the route mover moved routes off a down node whether or not
-- automatic failover was switched on; it now honours the switch, which is
-- off by default. An install that already has nodes and never saved the
-- switch gets it on, so routes keep moving after the upgrade. A saved
-- choice is kept, and a fresh install (no nodes yet) starts with it off.
INSERT IGNORE INTO settings (`key`, value, is_encrypted)
SELECT 'failover.auto_enabled', '1', 0 FROM caddy_nodes LIMIT 1;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- No-op: the row cannot be told apart from one an operator saved.
SELECT 1;
-- +goose StatementEnd
