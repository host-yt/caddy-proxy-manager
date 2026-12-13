-- +goose Up
-- Opaque identity keys compare byte for byte, including trailing spaces.
-- 1020 bytes preserve the full capacity of each former utf8mb4 VARCHAR(255).
-- SQLite already uses binary collation for these TEXT columns and skips MODIFY.
ALTER TABLE oauth_identities
    MODIFY COLUMN issuer VARBINARY(1020) NOT NULL DEFAULT '',
    MODIFY COLUMN subject VARBINARY(1020) NOT NULL;

-- +goose Down
-- A downgrade cannot merge identities that only the old collation equated.
-- The existing unique key rejects a downgrade if such identities are present.
ALTER TABLE oauth_identities
    MODIFY COLUMN issuer VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
    MODIFY COLUMN subject VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL;
