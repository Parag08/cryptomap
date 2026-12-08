-- name: InsertFinding :one
-- Returns no row when the finding already exists, or when the asset or the
-- run is not the organization's.
INSERT INTO findings (org_id, asset_id, rule_id, severity, risk_score, risk_factors, wave, title, recommendation,
                      status, first_seen, last_seen, last_scan_run_id)
SELECT a.org_id, a.id, sqlc.arg(rule_id)::text, sqlc.arg(severity)::text, sqlc.arg(risk_score)::float8,
       sqlc.arg(risk_factors)::jsonb, sqlc.arg(wave)::text, sqlc.arg(title)::text, sqlc.arg(recommendation)::text,
       'open', sqlc.arg(seen_at)::timestamptz, sqlc.arg(seen_at)::timestamptz, sqlc.narg(last_scan_run_id)::uuid
FROM assets a
WHERE a.org_id = sqlc.arg(org_id) AND a.id = sqlc.arg(asset_id)
  AND (sqlc.narg(last_scan_run_id)::uuid IS NULL
       OR EXISTS (SELECT 1 FROM scan_runs r WHERE r.id = sqlc.narg(last_scan_run_id)::uuid AND r.org_id = a.org_id))
ON CONFLICT (asset_id, rule_id) DO NOTHING
RETURNING *;

-- name: LockFinding :one
-- Holds the row until the transaction ends, so its status cannot change
-- between reading it and writing the event that records the change.
SELECT * FROM findings WHERE org_id = sqlc.arg(org_id) AND asset_id = sqlc.arg(asset_id) AND rule_id = sqlc.arg(rule_id)
FOR UPDATE;

-- name: LockFindingByID :one
SELECT * FROM findings WHERE org_id = $1 AND id = $2 FOR UPDATE;

-- name: UpdateFinding :one
-- A seen-again finding: accepted stays accepted, anything else is open.
UPDATE findings f SET
    severity = sqlc.arg(severity), risk_score = sqlc.arg(risk_score), risk_factors = sqlc.arg(risk_factors),
    wave = sqlc.arg(wave), title = sqlc.arg(title), recommendation = sqlc.arg(recommendation),
    status = CASE WHEN f.status = 'accepted' THEN 'accepted' ELSE 'open' END,
    resolved_at = NULL,
    first_seen = LEAST(f.first_seen, sqlc.arg(seen_at)::timestamptz),
    last_seen = GREATEST(f.last_seen, sqlc.arg(seen_at)::timestamptz),
    last_scan_run_id = sqlc.narg(last_scan_run_id)::uuid
WHERE f.org_id = sqlc.arg(org_id) AND f.id = sqlc.arg(id)
  AND (sqlc.narg(last_scan_run_id)::uuid IS NULL
       OR EXISTS (SELECT 1 FROM scan_runs r WHERE r.id = sqlc.narg(last_scan_run_id)::uuid AND r.org_id = f.org_id))
RETURNING *;

-- name: WidenFindingFirstSeen :one
-- A report older than the finding's resolution: it only proves the finding
-- existed earlier.
UPDATE findings SET first_seen = LEAST(first_seen, sqlc.arg(seen_at)::timestamptz)
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(id)
RETURNING *;

-- name: ClearFindingCryptoUses :exec
DELETE FROM finding_crypto_uses l USING findings f
WHERE f.id = l.finding_id AND f.org_id = sqlc.arg(org_id) AND l.finding_id = sqlc.arg(finding_id);

-- name: SetFindingCryptoUses :exec
INSERT INTO finding_crypto_uses (finding_id, crypto_use_id, position)
SELECT f.id, c.id, min(u.position)::int
FROM unnest(sqlc.arg(crypto_use_ids)::uuid[]) WITH ORDINALITY AS u (id, position)
JOIN findings f ON f.id = sqlc.arg(finding_id)::uuid AND f.org_id = sqlc.arg(org_id)
JOIN crypto_uses c ON c.id = u.id AND c.org_id = f.org_id
GROUP BY f.id, c.id;

-- name: ListFindings :many
SELECT sqlc.embed(f),
       COALESCE((SELECT array_agg(l.crypto_use_id ORDER BY l.position)
                 FROM finding_crypto_uses l WHERE l.finding_id = f.id), '{}')::uuid[] AS crypto_use_ids
FROM findings f
WHERE f.org_id = $1
ORDER BY f.seq;

-- name: ResolveUnseenFindings :many
-- The findings last reported by an earlier run of the same source: that
-- source has now looked again, successfully, and did not report them.
UPDATE findings f SET status = 'resolved', resolved_at = sqlc.arg(resolved_at)::timestamptz, accepted_until = NULL
FROM scan_runs last, scan_runs this
WHERE this.org_id = sqlc.arg(org_id) AND this.id = sqlc.arg(scan_run_id)
  AND f.org_id = this.org_id AND f.status IN ('open', 'accepted')
  AND last.id = f.last_scan_run_id AND last.id <> this.id AND last.source_id = this.source_id
  AND last.started_at <= this.started_at
RETURNING f.id;

-- name: AcceptFinding :one
UPDATE findings SET status = 'accepted', accepted_until = sqlc.arg(accepted_until)::timestamptz
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(id) AND status = 'open'
RETURNING *;

-- name: ExpireAcceptances :many
-- Every organization: this is the maintenance job, not a request.
UPDATE findings SET status = 'open', accepted_until = NULL
WHERE status = 'accepted' AND accepted_until <= sqlc.arg(now)::timestamptz
RETURNING id;

-- name: AddFindingEvents :exec
INSERT INTO finding_events (finding_id, actor_user_id, kind, note, expires_at, created_at)
SELECT id, sqlc.narg(actor_user_id)::uuid, sqlc.arg(kind)::text, sqlc.arg(note)::text,
       sqlc.narg(expires_at)::timestamptz, sqlc.arg(created_at)::timestamptz
FROM unnest(sqlc.arg(finding_ids)::uuid[]) AS id;

-- name: UserInOrg :one
SELECT EXISTS (SELECT 1 FROM users WHERE org_id = $1 AND id = $2);

-- name: ListFindingEvents :many
SELECT e.* FROM finding_events e
JOIN findings f ON f.id = e.finding_id
WHERE f.org_id = $1 AND e.finding_id = $2
ORDER BY e.seq;

-- name: FindingCryptoUseIDs :many
SELECT l.crypto_use_id FROM finding_crypto_uses l
JOIN findings f ON f.id = l.finding_id
WHERE f.org_id = $1 AND l.finding_id = $2
ORDER BY l.position;

-- name: AddReadinessSnapshot :one
-- One point per run and scope: storing it again (a retried job) replaces it.
INSERT INTO readiness_snapshots (org_id, scan_run_id, scope, scope_ref, readiness, readiness_achievable, counts, created_at)
SELECT r.org_id, r.id, sqlc.arg(scope)::text, sqlc.arg(scope_ref)::text, sqlc.arg(readiness)::float8,
       sqlc.arg(readiness_achievable)::float8, sqlc.narg(counts)::jsonb, sqlc.arg(created_at)::timestamptz
FROM scan_runs r
WHERE r.org_id = sqlc.arg(org_id) AND r.id = sqlc.arg(scan_run_id)
ON CONFLICT (scan_run_id, scope, scope_ref) DO UPDATE SET
    readiness = EXCLUDED.readiness, readiness_achievable = EXCLUDED.readiness_achievable,
    counts = EXCLUDED.counts, created_at = EXCLUDED.created_at
RETURNING *;

-- name: ListReadinessSnapshots :many
SELECT * FROM readiness_snapshots WHERE org_id = $1 AND scope = $2 AND scope_ref = $3 ORDER BY seq;
