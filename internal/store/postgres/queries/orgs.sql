-- name: LockBootstrap :exec
-- Serializes concurrent bootstraps until the surrounding transaction ends.
SELECT pg_advisory_xact_lock(hashtext('cryptomap.bootstrap'));

-- name: EnsureDefaultOrg :one
-- Creates the first organization if there is none. Returns no row when one already exists.
INSERT INTO orgs (name)
SELECT sqlc.arg(name)::text
WHERE NOT EXISTS (SELECT 1 FROM orgs)
RETURNING *;

-- name: ListOrgs :many
-- Used by bootstrap and admin commands only, which act before any organization is chosen.
SELECT * FROM orgs ORDER BY created_at, id;

-- name: GetOrg :one
SELECT * FROM orgs WHERE id = $1;
