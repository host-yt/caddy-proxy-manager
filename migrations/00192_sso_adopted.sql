-- +goose Up
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig192_up;
CREATE PROCEDURE hpg_mig192_up()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='sso_adopted') THEN
        ALTER TABLE users ADD COLUMN sso_adopted TINYINT NULL DEFAULT 0;
    END IF;
END;
CALL hpg_mig192_up();
DROP PROCEDURE IF EXISTS hpg_mig192_up;
-- +goose StatementEnd

-- Recovery or unlink can remove the last identity. Only successful panel
-- provider events for this account prove prior use when no link survives.
UPDATE users SET sso_adopted = 1
 WHERE EXISTS (SELECT 1 FROM oauth_identities WHERE user_id = users.id)
    OR EXISTS (
        SELECT 1 FROM audit_log a
         WHERE a.user_id = users.id AND a.actor_type = 'user'
           AND a.created_at >= users.created_at
           AND a.action IN ('oauth.link', 'oauth.unlink',
                            'oauth.login.success', 'oidc.login.success',
                            'oauth.user.provisioned', 'oidc.user.provisioned')
    );

-- A pruned history is indistinguishable from no prior use. Reserve 0 for
-- new accounts so an email match cannot retire a legacy client's credentials.
UPDATE users SET sso_adopted = NULL WHERE sso_adopted = 0;

-- +goose Down
-- +goose StatementBegin
DROP PROCEDURE IF EXISTS hpg_mig192_down;
CREATE PROCEDURE hpg_mig192_down()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='sso_adopted') THEN
        ALTER TABLE users DROP COLUMN sso_adopted;
    END IF;
END;
CALL hpg_mig192_down();
DROP PROCEDURE IF EXISTS hpg_mig192_down;
-- +goose StatementEnd
