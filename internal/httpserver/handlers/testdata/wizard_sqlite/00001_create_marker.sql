-- +goose Up
CREATE TABLE wizard_marker (id INTEGER PRIMARY KEY);
INSERT INTO wizard_marker (id) VALUES (1);

-- +goose Down
DROP TABLE wizard_marker;
