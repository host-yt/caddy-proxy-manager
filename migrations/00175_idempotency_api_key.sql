-- +goose Up
-- Keep legacy reservations until expiry. Their originating credential is
-- unknown, so their completed responses cannot be replayed.
ALTER TABLE idempotency_keys ADD COLUMN api_key_id BIGINT NULL;

-- +goose Down
ALTER TABLE idempotency_keys DROP COLUMN api_key_id;
