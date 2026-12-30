-- +goose Up
-- +goose StatementBegin
-- Older admin plans inherited the disabled column default. Match the exact
-- platform names used by ensureAdminPlan even on case-insensitive databases.
UPDATE plans
   SET external_proxy_enabled = 1
 WHERE external_proxy_enabled = 0 AND reseller_id IS NULL AND kind = 'npm'
   AND HEX(name) IN (HEX('_admin-self'), HEX(CONCAT('_admin-self-', node_group_id)));
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Previously enabled plans cannot be distinguished from backfilled ones.
SELECT 1;
-- +goose StatementEnd
