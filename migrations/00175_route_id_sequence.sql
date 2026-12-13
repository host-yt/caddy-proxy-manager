-- +goose Up
-- MariaDB already allocates route IDs with AUTO_INCREMENT.
SELECT 1;

-- +goose Down
SELECT 1;
