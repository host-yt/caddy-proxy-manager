-- After migration 192, bind the reviewed id, email, creation time and auth
-- epoch for one confirmed former panel SSO user. See docs/INSTALL.md.
UPDATE users SET sso_adopted = 1
 WHERE id = ? AND HEX(email) = HEX(?) AND CAST(created_at AS CHAR) = ? AND auth_epoch = ?
   AND role = 'client' AND sso_adopted IS NULL
   AND NOT EXISTS (SELECT 1 FROM oauth_identities WHERE user_id = users.id);
