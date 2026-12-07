-- name: CreateSession :one
-- Opens a session only if the user still has the password hash the login
-- verified and is not disabled. FOR SHARE makes this wait for a concurrent
-- password reset (which updates the user row, then deletes the sessions) and
-- re-check afterwards, so no session opened with the old password outlives it.
INSERT INTO sessions (user_id, token_hash, expires_at, ip, user_agent)
SELECT u.id, sqlc.arg(token_hash), sqlc.arg(expires_at), sqlc.arg(ip), sqlc.arg(user_agent)
FROM (
    SELECT users.id FROM users
    WHERE users.id = sqlc.arg(user_id)
      AND users.password_hash = sqlc.arg(password_hash)
      AND users.disabled_at IS NULL
    FOR SHARE
) u
RETURNING *;

-- name: GetLiveSession :one
-- Resolves a cookie to its user and organization. Expired sessions and
-- disabled users do not match. The token hash is the credential, so there is
-- no organization to filter by yet; the result carries it.
SELECT s.id AS session_id, s.expires_at, u.id AS user_id, u.org_id, o.name AS org_name, u.email, u.role
FROM sessions s
JOIN users u ON u.id = s.user_id
JOIN orgs o ON o.id = u.org_id
WHERE s.token_hash = $1
  AND s.expires_at > now()
  AND u.disabled_at IS NULL;

-- name: DeleteSessionByTokenHash :execrows
DELETE FROM sessions WHERE token_hash = $1;

-- name: DeleteUserSessions :execrows
DELETE FROM sessions s
USING users u
WHERE s.user_id = u.id AND u.org_id = $1 AND u.id = $2;

-- name: DeleteExpiredSessions :execrows
-- Housekeeping across all organizations.
DELETE FROM sessions WHERE expires_at <= now();
