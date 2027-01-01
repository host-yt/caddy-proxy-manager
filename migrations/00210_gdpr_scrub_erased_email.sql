-- +goose Up
-- Earlier erasures kept the address of the erased user in the deletion log,
-- the gdpr.delete entry and the user's own sign-in entries.
-- +goose StatementBegin
UPDATE audit_log SET meta = NULL WHERE action = 'gdpr.delete';
-- +goose StatementEnd
-- +goose StatementBegin
UPDATE audit_log SET entity_id = CONCAT('deleted-user-', user_id, '@hpg.invalid')
 WHERE entity IN ('auth', 'user') AND entity_id LIKE '%@%'
   AND user_id IN (SELECT user_id FROM data_deletions);
-- +goose StatementEnd
-- +goose StatementBegin
UPDATE data_deletions SET email = CONCAT('deleted-user-', user_id, '@hpg.invalid');
-- +goose StatementEnd

-- +goose Down
-- Redaction is one-way.
SELECT 1;
