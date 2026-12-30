-- Only for independently verified owners while panel writes are paused.
INSERT INTO oauth_identities (user_id, provider, issuer, subject, email)
SELECT u.id, 'oidc', verified.iss, verified.sub_id, u.email
  FROM users u
 CROSS JOIN (SELECT ? AS iss, ? AS sub_id) verified
  LEFT JOIN oauth_identities i ON i.user_id = u.id
 WHERE u.id = ? AND HEX(u.email) = HEX(?) AND CAST(u.created_at AS CHAR) = ? AND u.auth_epoch = ?
   AND u.role = 'client' AND u.is_active = 1 AND u.sso_adopted IS NULL AND i.id IS NULL
   AND LENGTH(verified.iss) BETWEEN 1 AND 255 AND LENGTH(verified.sub_id) BETWEEN 1 AND 255
   AND EXISTS (SELECT 1 FROM settings WHERE `key` = 'oidc.issuer' AND HEX(value) = HEX(verified.iss))
   AND EXISTS (SELECT 1 FROM settings WHERE `key` = 'oidc.enabled' AND value = '1')
   AND EXISTS (SELECT 1 FROM settings WHERE `key` = 'oidc.password_login_disabled' AND value = '1');
