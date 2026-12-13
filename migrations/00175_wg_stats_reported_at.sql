-- +goose Up
-- Persist the peer's accounting timestamp alongside its raw counters. Zero
-- gives existing and new peers the bounded first-report allowance once.
ALTER TABLE customer_wg_peer ADD COLUMN stats_reported_at_us BIGINT NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE customer_wg_peer DROP COLUMN stats_reported_at_us;
