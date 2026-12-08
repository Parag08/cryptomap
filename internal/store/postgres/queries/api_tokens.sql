-- name: CreateAPIToken :one
-- The creator must be a user of the organization.
INSERT INTO api_tokens (org_id, created_by, name, token_hash, scopes, expires_at, created_at)
SELECT u.org_id, u.id, sqlc.arg(name), sqlc.arg(token_hash), sqlc.arg(scopes)::text[], sqlc.narg(expires_at), sqlc.arg(created_at)
FROM users u
WHERE u.org_id = sqlc.arg(org_id) AND u.id = sqlc.arg(created_by)
RETURNING *;

-- name: ListAPITokens :many
-- Every token of the organization, revoked and expired ones included, newest first.
SELECT t.id, t.org_id, t.created_by, t.name, t.scopes, t.expires_at, t.created_at, t.last_used_at, t.revoked_at,
       u.email AS created_by_email
FROM api_tokens t
JOIN users u ON u.id = t.created_by
WHERE t.org_id = $1
ORDER BY t.created_at DESC, t.id;

-- name: RevokeAPIToken :execrows
-- Revoking again keeps the first time.
UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, sqlc.arg(revoked_at)::timestamptz)
WHERE org_id = $1 AND id = $2;

-- name: UseAPIToken :one
-- Resolves a bearer token to the user it acts for and stamps its use.
-- Revoked and expired tokens and tokens of disabled users do not match. The
-- token hash is the credential, so there is no organization to filter by
-- yet; the result carries it.
UPDATE api_tokens t SET last_used_at = now()
FROM users u, orgs o
WHERE t.token_hash = $1
  AND t.revoked_at IS NULL
  AND (t.expires_at IS NULL OR t.expires_at > now())
  AND u.id = t.created_by AND u.org_id = t.org_id AND u.disabled_at IS NULL
  AND o.id = t.org_id
RETURNING t.id AS token_id, t.scopes, u.id AS user_id, t.org_id, o.name AS org_name, u.email, u.role;
