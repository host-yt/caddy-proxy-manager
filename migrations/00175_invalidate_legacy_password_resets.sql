-- +goose Up
-- Old reset proofs may predate a password replacement. They cannot be
-- distinguished from current proofs, so require a fresh link on upgrade.
UPDATE password_resets SET used_at = CURRENT_TIMESTAMP
WHERE used_at IS NULL AND expires_at > CURRENT_TIMESTAMP;

-- +goose Down
-- Do not restore invalidated proofs.
SELECT 1;
