-- name: CreateUser :one
INSERT INTO users (org_id, email, password_hash, role)
VALUES ($1, lower(sqlc.arg(email)::text), $2, $3)
RETURNING *;

-- name: GetUserByEmail :one
-- Login lookup. Email is unique across organizations, so this is the one user
-- query that cannot filter by organization: it is how the organization is found.
SELECT * FROM users WHERE email = lower(sqlc.arg(email)::text);

-- name: GetUser :one
SELECT * FROM users WHERE org_id = $1 AND id = $2;

-- name: ListUsers :many
SELECT * FROM users WHERE org_id = $1 ORDER BY email;

-- name: SetUserPassword :execrows
UPDATE users SET password_hash = $3 WHERE org_id = $1 AND id = $2;

-- name: SetUserDisabled :execrows
UPDATE users
SET disabled_at = CASE WHEN sqlc.arg(disabled)::boolean THEN now() ELSE NULL END
WHERE org_id = $1 AND id = $2;

-- name: TouchUserLogin :exec
UPDATE users SET last_login_at = now() WHERE org_id = $1 AND id = $2;
