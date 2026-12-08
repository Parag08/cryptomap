-- Every statement here filters on the organization. A write that names a row
-- of another organization matches nothing and returns no row.

-- name: CreateSource :one
INSERT INTO sources (org_id, kind, ref, display_name, default_secrecy_years, verify_token, verified_at, verified_by, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING *;

-- name: GetSource :one
SELECT * FROM sources WHERE org_id = $1 AND id = $2;

-- name: VerifySource :one
UPDATE sources SET
    verified_by = CASE WHEN verified_at IS NULL THEN sqlc.arg(verified_by)::text ELSE verified_by END,
    verified_at = COALESCE(verified_at, sqlc.arg(at)::timestamptz)
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(id)
RETURNING *;

-- name: SetSourceConfig :execrows
UPDATE sources SET config_encrypted = sqlc.narg(config_encrypted)
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(id);

-- name: GetSourceConfig :one
SELECT config_encrypted FROM sources WHERE org_id = $1 AND id = $2;

-- name: ListSources :many
SELECT * FROM sources WHERE org_id = $1 ORDER BY seq;

-- name: CreateScanRun :one
INSERT INTO scan_runs (org_id, source_id, status, created_at, registry_version, rules_version)
SELECT s.org_id, s.id, 'queued', sqlc.arg(created_at)::timestamptz, sqlc.arg(registry_version)::int, sqlc.arg(rules_version)::int
FROM sources s
WHERE s.org_id = sqlc.arg(org_id) AND s.id = sqlc.arg(source_id)
RETURNING *;

-- name: StartScanRun :one
UPDATE scan_runs SET status = 'running', started_at = sqlc.arg(started_at)
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(id) AND status = 'queued'
RETURNING *;

-- name: FinishScanRun :one
UPDATE scan_runs
SET status = sqlc.arg(status), finished_at = sqlc.arg(finished_at), counts = sqlc.narg(counts), error = sqlc.arg(error)
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(id) AND status = 'running'
RETURNING *;

-- name: CountFinishedScans :one
-- The one query without an org_id filter: a single number for the public
-- homepage, which names no organization (docs/decisions/0008).
SELECT count(*) FROM scan_runs WHERE status IN ('succeeded', 'partial');

-- name: GetScanRun :one
SELECT * FROM scan_runs WHERE org_id = $1 AND id = $2;

-- name: ListScanRuns :many
SELECT * FROM scan_runs WHERE org_id = $1 AND source_id = $2 ORDER BY seq;

-- name: UpsertOwner :one
INSERT INTO owners (org_id, name, email) VALUES ($1, $2, $3)
ON CONFLICT (org_id, name) DO UPDATE SET email = EXCLUDED.email
RETURNING *;

-- name: ListOwners :many
SELECT * FROM owners WHERE org_id = $1 ORDER BY seq;

-- name: UpsertAsset :one
-- Returns no row when the owner is not one of the organization's.
INSERT INTO assets (org_id, type, natural_key, name, exposure, owner_id, secrecy_years, labels, first_seen, last_seen)
SELECT sqlc.arg(org_id)::uuid, sqlc.arg(type)::text, sqlc.arg(natural_key)::text, sqlc.arg(name)::text, sqlc.arg(exposure)::text,
       sqlc.narg(owner_id)::uuid, sqlc.narg(secrecy_years)::int, sqlc.arg(labels)::jsonb,
       sqlc.arg(seen_at)::timestamptz, sqlc.arg(seen_at)::timestamptz
WHERE sqlc.narg(owner_id)::uuid IS NULL
   OR EXISTS (SELECT 1 FROM owners o WHERE o.id = sqlc.narg(owner_id)::uuid AND o.org_id = sqlc.arg(org_id)::uuid)
ON CONFLICT (org_id, type, natural_key) DO UPDATE SET
    name = EXCLUDED.name, exposure = EXCLUDED.exposure,
    owner_id = COALESCE(EXCLUDED.owner_id, assets.owner_id),
    secrecy_years = COALESCE(EXCLUDED.secrecy_years, assets.secrecy_years), labels = EXCLUDED.labels,
    first_seen = LEAST(assets.first_seen, EXCLUDED.first_seen),
    last_seen = GREATEST(assets.last_seen, EXCLUDED.last_seen)
RETURNING *;

-- name: GetAsset :one
SELECT * FROM assets WHERE org_id = $1 AND id = $2;

-- name: SetAssetAttributes :one
-- Returns no row when the asset or the owner is not one of the organization's.
UPDATE assets a
SET owner_id = CASE WHEN sqlc.arg(set_owner)::bool THEN sqlc.narg(owner_id)::uuid ELSE a.owner_id END,
    secrecy_years = CASE WHEN sqlc.arg(set_secrecy)::bool THEN sqlc.narg(secrecy_years)::int ELSE a.secrecy_years END
WHERE a.org_id = sqlc.arg(org_id) AND a.id = sqlc.arg(id)
  AND (NOT sqlc.arg(set_owner)::bool OR sqlc.narg(owner_id)::uuid IS NULL
       OR EXISTS (SELECT 1 FROM owners o WHERE o.id = sqlc.narg(owner_id)::uuid AND o.org_id = a.org_id))
RETURNING *;

-- name: ListAssets :many
SELECT * FROM assets
WHERE org_id = sqlc.arg(org_id) AND (sqlc.arg(type)::text = '' OR type = sqlc.arg(type)::text)
ORDER BY seq;

-- name: RecordAssetSource :execrows
-- The run must be a run of the source, and all three rows the organization's.
INSERT INTO asset_sources (asset_id, source_id, first_scan_run_id, last_scan_run_id)
SELECT a.id, r.source_id, r.id, r.id
FROM assets a, scan_runs r
WHERE a.org_id = sqlc.arg(org_id) AND a.id = sqlc.arg(asset_id)
  AND r.org_id = sqlc.arg(org_id) AND r.id = sqlc.arg(scan_run_id) AND r.source_id = sqlc.arg(source_id)
ON CONFLICT (asset_id, source_id) DO UPDATE SET last_scan_run_id = EXCLUDED.last_scan_run_id;

-- name: ListAssetSources :many
SELECT s.* FROM asset_sources s
JOIN assets a ON a.id = s.asset_id
WHERE a.org_id = $1 AND s.asset_id = $2
ORDER BY s.seq;

-- name: ListAllAssetSources :many
SELECT s.* FROM asset_sources s
JOIN assets a ON a.id = s.asset_id
WHERE a.org_id = $1
ORDER BY s.seq;

-- name: LinkAssets :execrows
INSERT INTO asset_links (org_id, from_asset, to_asset, relation, first_seen, last_seen)
SELECT f.org_id, f.id, t.id, sqlc.arg(relation)::text, sqlc.arg(seen_at)::timestamptz, sqlc.arg(seen_at)::timestamptz
FROM assets f, assets t
WHERE f.org_id = sqlc.arg(org_id) AND f.id = sqlc.arg(from_asset)
  AND t.org_id = sqlc.arg(org_id) AND t.id = sqlc.arg(to_asset)
ON CONFLICT (from_asset, to_asset, relation) DO UPDATE SET
    first_seen = LEAST(asset_links.first_seen, EXCLUDED.first_seen),
    last_seen = GREATEST(asset_links.last_seen, EXCLUDED.last_seen);

-- name: ListAssetLinks :many
SELECT * FROM asset_links WHERE org_id = $1 ORDER BY seq;

-- name: UpsertCryptoUse :one
-- Returns no row when the asset or the run is not the organization's.
INSERT INTO crypto_uses (org_id, asset_id, algorithm, purpose, status, context, confidence, registry_version,
                         first_seen, last_seen, last_scan_run_id)
SELECT a.org_id, a.id, sqlc.arg(algorithm)::text, sqlc.arg(purpose)::text, sqlc.arg(status)::text, sqlc.arg(context)::text,
       sqlc.arg(confidence)::float8, sqlc.arg(registry_version)::int,
       sqlc.arg(seen_at)::timestamptz, sqlc.arg(seen_at)::timestamptz, sqlc.narg(last_scan_run_id)::uuid
FROM assets a
WHERE a.org_id = sqlc.arg(org_id) AND a.id = sqlc.arg(asset_id)
  AND (sqlc.narg(last_scan_run_id)::uuid IS NULL
       OR EXISTS (SELECT 1 FROM scan_runs r WHERE r.id = sqlc.narg(last_scan_run_id)::uuid AND r.org_id = a.org_id))
ON CONFLICT (asset_id, algorithm, purpose, context) DO UPDATE SET
    status = EXCLUDED.status, confidence = EXCLUDED.confidence, registry_version = EXCLUDED.registry_version,
    last_scan_run_id = EXCLUDED.last_scan_run_id,
    first_seen = LEAST(crypto_uses.first_seen, EXCLUDED.first_seen),
    last_seen = GREATEST(crypto_uses.last_seen, EXCLUDED.last_seen)
RETURNING *;

-- name: ListCryptoUses :many
SELECT * FROM crypto_uses
WHERE org_id = sqlc.arg(org_id) AND (sqlc.narg(asset_id)::uuid IS NULL OR asset_id = sqlc.narg(asset_id)::uuid)
ORDER BY seq;

-- name: CryptoUsesByID :many
SELECT id, asset_id FROM crypto_uses WHERE org_id = sqlc.arg(org_id) AND id = ANY (sqlc.arg(ids)::uuid[]);

-- name: EnsureObservationPartition :exec
SELECT ensure_observation_partition(sqlc.arg(observed_at)::timestamptz);

-- name: DropObservationPartitions :one
SELECT drop_observation_partitions(sqlc.arg(cutoff)::timestamptz)::int AS dropped;

-- name: AddObservation :one
INSERT INTO observations (org_id, scan_run_id, source, kind, payload_version, subject, payload, observed_at)
SELECT r.org_id, r.id, sqlc.arg(source)::text, sqlc.arg(kind)::text, sqlc.arg(payload_version)::int,
       sqlc.arg(subject)::jsonb, sqlc.narg(payload)::jsonb, sqlc.arg(observed_at)::timestamptz
FROM scan_runs r
WHERE r.org_id = sqlc.arg(org_id) AND r.id = sqlc.arg(scan_run_id)
RETURNING id;

-- name: ListObservations :many
SELECT * FROM observations WHERE org_id = $1 AND scan_run_id = $2 ORDER BY seq;

-- name: SetEvidence :execrows
-- Latest wins: an older excerpt arriving late changes nothing.
INSERT INTO evidence (crypto_use_id, source, observation_id, observed_at, excerpt)
SELECT u.id, sqlc.arg(source)::text, sqlc.narg(observation_id)::uuid, sqlc.arg(observed_at)::timestamptz, sqlc.narg(excerpt)::jsonb
FROM crypto_uses u
WHERE u.org_id = sqlc.arg(org_id) AND u.id = sqlc.arg(crypto_use_id)
ON CONFLICT (crypto_use_id, source) DO UPDATE SET
    observation_id = EXCLUDED.observation_id, observed_at = EXCLUDED.observed_at, excerpt = EXCLUDED.excerpt
WHERE EXCLUDED.observed_at >= evidence.observed_at;

-- name: CryptoUseExists :one
SELECT EXISTS (SELECT 1 FROM crypto_uses WHERE org_id = $1 AND id = $2);

-- name: ListEvidence :many
SELECT e.* FROM evidence e
JOIN crypto_uses u ON u.id = e.crypto_use_id
WHERE u.org_id = sqlc.arg(org_id)
  AND (sqlc.narg(crypto_use_id)::uuid IS NULL OR e.crypto_use_id = sqlc.narg(crypto_use_id)::uuid)
ORDER BY e.seq;
