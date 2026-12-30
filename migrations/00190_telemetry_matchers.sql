-- +goose Up
-- The runner installs the per-host update trigger under the migration lock.
DROP TRIGGER IF EXISTS telemetry_route_update;

-- +goose Down
DROP TRIGGER IF EXISTS telemetry_route_resume;
DROP TRIGGER IF EXISTS telemetry_route_update;
