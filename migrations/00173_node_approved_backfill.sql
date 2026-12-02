-- +goose Up
-- +goose StatementBegin
-- Enabling a node now requires approval, and only approved nodes receive
-- pushes and health probes. Nodes enabled before approval existed (00006 added
-- approved_at without a backfill) are marked approved so they keep serving.
UPDATE caddy_nodes
   SET approved_at = COALESCE(created_at, CURRENT_TIMESTAMP)
 WHERE is_enabled = 1 AND approved_at IS NULL;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Data backfill; which rows were unapproved before it is not recoverable.
SELECT 1;
-- +goose StatementEnd
