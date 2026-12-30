-- +goose Up
-- +goose StatementBegin
INSERT IGNORE INTO reseller_plan_features (reseller_plan_id, feature)
SELECT id, 'egress' FROM reseller_plans WHERE name = 'Unlimited';
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DELETE FROM reseller_plan_features WHERE feature = 'egress'
AND reseller_plan_id IN (SELECT id FROM reseller_plans WHERE name = 'Unlimited');
-- +goose StatementEnd
