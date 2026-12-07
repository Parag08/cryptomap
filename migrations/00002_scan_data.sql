-- +goose Up

-- Every table carries org_id, directly or through its parent. The seq columns
-- give listings a stable insertion order.

CREATE TABLE sources (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                uuid NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    kind                  text NOT NULL CHECK (kind <> ''),
    ref                   text NOT NULL CHECK (ref <> ''),
    display_name          text NOT NULL DEFAULT '',
    -- Reserved for collector settings (W3); encrypted by the application.
    config_encrypted      bytea,
    default_secrecy_years integer CHECK (default_secrecy_years >= 0),
    verify_token          text NOT NULL DEFAULT '',
    verified_at           timestamptz,
    created_at            timestamptz NOT NULL,
    seq                   bigint GENERATED ALWAYS AS IDENTITY,
    UNIQUE (org_id, kind, ref)
);

CREATE TABLE scan_runs (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           uuid NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    source_id        uuid NOT NULL REFERENCES sources (id) ON DELETE CASCADE,
    status           text NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'partial')),
    created_at       timestamptz NOT NULL,
    started_at       timestamptz,
    finished_at      timestamptz,
    counts           jsonb,
    error            text NOT NULL DEFAULT '',
    registry_version integer NOT NULL CHECK (registry_version >= 1),
    rules_version    integer NOT NULL CHECK (rules_version >= 1),
    seq              bigint GENERATED ALWAYS AS IDENTITY
);
CREATE INDEX scan_runs_source_idx ON scan_runs (org_id, source_id, seq);

-- Append-only and partitioned by calendar month (UTC) of observed_at, so the
-- retention job drops whole months. Partitions are created on demand.
CREATE SEQUENCE observations_seq;
CREATE TABLE observations (
    id              uuid NOT NULL DEFAULT gen_random_uuid(),
    org_id          uuid NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    scan_run_id     uuid NOT NULL REFERENCES scan_runs (id) ON DELETE CASCADE,
    source          text NOT NULL CHECK (source <> ''),
    kind            text NOT NULL CHECK (kind <> ''),
    payload_version integer NOT NULL CHECK (payload_version >= 1),
    subject         jsonb NOT NULL,
    payload         jsonb,
    observed_at     timestamptz NOT NULL,
    seq             bigint NOT NULL DEFAULT nextval('observations_seq'),
    PRIMARY KEY (id, observed_at)
) PARTITION BY RANGE (observed_at);
ALTER SEQUENCE observations_seq OWNED BY observations.seq;
CREATE INDEX observations_run_idx ON observations (org_id, scan_run_id, seq);

-- +goose StatementBegin
CREATE FUNCTION ensure_observation_partition(ts timestamptz) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    month_start timestamp := date_trunc('month', ts AT TIME ZONE 'UTC');
    name text := 'observations_' || to_char(month_start, 'YYYY_MM');
BEGIN
    -- One creator at a time: concurrent CREATE TABLE IF NOT EXISTS can still collide.
    PERFORM pg_advisory_xact_lock(hashtext('cryptomap.observation-partition'));
    EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF observations FOR VALUES FROM (%L) TO (%L)',
        name, month_start AT TIME ZONE 'UTC', (month_start + interval '1 month') AT TIME ZONE 'UTC');
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Drops every month that ended at or before the cutoff; returns how many.
CREATE FUNCTION drop_observation_partitions(cutoff timestamptz) RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE
    part record;
    dropped integer := 0;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('cryptomap.observation-partition'));
    FOR part IN
        SELECT c.relname AS name
        FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'observations'::regclass AND c.relname ~ '^observations_\d{4}_\d{2}$'
    LOOP
        IF (to_timestamp(right(part.name, 7), 'YYYY_MM')::timestamp + interval '1 month') AT TIME ZONE 'UTC' <= cutoff THEN
            EXECUTE format('DROP TABLE %I', part.name);
            dropped := dropped + 1;
        END IF;
    END LOOP;
    RETURN dropped;
END
$$;
-- +goose StatementEnd

CREATE TABLE owners (
    id     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    name   text NOT NULL CHECK (name <> ''),
    email  text NOT NULL DEFAULT '',
    seq    bigint GENERATED ALWAYS AS IDENTITY,
    UNIQUE (org_id, name)
);

CREATE TABLE assets (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    type          text NOT NULL CHECK (type IN ('endpoint', 'certificate', 'key', 'cloud-resource', 'repo', 'code-location', 'dependency')),
    natural_key   text NOT NULL CHECK (natural_key <> ''),
    name          text NOT NULL DEFAULT '',
    exposure      text NOT NULL DEFAULT '',
    owner_id      uuid REFERENCES owners (id) ON DELETE SET NULL,
    secrecy_years integer CHECK (secrecy_years >= 0),
    labels        jsonb NOT NULL DEFAULT '{}',
    first_seen    timestamptz NOT NULL,
    last_seen     timestamptz NOT NULL,
    seq           bigint GENERATED ALWAYS AS IDENTITY,
    UNIQUE (org_id, type, natural_key)
);
CREATE INDEX assets_owner_idx ON assets (owner_id);

CREATE TABLE asset_sources (
    asset_id          uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    source_id         uuid NOT NULL REFERENCES sources (id) ON DELETE CASCADE,
    first_scan_run_id uuid NOT NULL REFERENCES scan_runs (id) ON DELETE CASCADE,
    last_scan_run_id  uuid NOT NULL REFERENCES scan_runs (id) ON DELETE CASCADE,
    seq               bigint GENERATED ALWAYS AS IDENTITY,
    PRIMARY KEY (asset_id, source_id)
);
CREATE INDEX asset_sources_source_idx ON asset_sources (source_id);

CREATE TABLE asset_links (
    org_id     uuid NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    from_asset uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    to_asset   uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    relation   text NOT NULL CHECK (relation <> ''),
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    seq        bigint GENERATED ALWAYS AS IDENTITY,
    PRIMARY KEY (from_asset, to_asset, relation),
    CHECK (from_asset <> to_asset)
);
CREATE INDEX asset_links_org_idx ON asset_links (org_id, seq);
CREATE INDEX asset_links_to_idx ON asset_links (to_asset);

CREATE TABLE crypto_uses (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           uuid NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    asset_id         uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    algorithm        text NOT NULL CHECK (algorithm <> ''),
    purpose          text NOT NULL CHECK (purpose <> ''),
    status           text NOT NULL CHECK (status <> ''),
    context          text NOT NULL CHECK (context <> ''),
    confidence       double precision NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    registry_version integer NOT NULL,
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    last_scan_run_id uuid REFERENCES scan_runs (id) ON DELETE SET NULL,
    seq              bigint GENERATED ALWAYS AS IDENTITY,
    UNIQUE (asset_id, algorithm, purpose, context)
);
CREATE INDEX crypto_uses_org_idx ON crypto_uses (org_id, seq);

CREATE TABLE evidence (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    crypto_use_id  uuid NOT NULL REFERENCES crypto_uses (id) ON DELETE CASCADE,
    source         text NOT NULL CHECK (source <> ''),
    -- Soft reference: the observation may have been pruned.
    observation_id uuid,
    observed_at    timestamptz NOT NULL,
    excerpt        jsonb,
    seq            bigint GENERATED ALWAYS AS IDENTITY,
    UNIQUE (crypto_use_id, source)
);

CREATE TABLE findings (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           uuid NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    asset_id         uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    rule_id          text NOT NULL CHECK (rule_id <> ''),
    severity         text NOT NULL CHECK (severity <> ''),
    risk_score       double precision NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    risk_factors     jsonb NOT NULL,
    wave             text NOT NULL CHECK (wave <> ''),
    title            text NOT NULL DEFAULT '',
    recommendation   text NOT NULL DEFAULT '',
    status           text NOT NULL CHECK (status IN ('open', 'resolved', 'accepted')),
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    last_scan_run_id uuid REFERENCES scan_runs (id) ON DELETE SET NULL,
    resolved_at      timestamptz,
    accepted_until   timestamptz,
    seq              bigint GENERATED ALWAYS AS IDENTITY,
    UNIQUE (asset_id, rule_id)
);
CREATE INDEX findings_org_idx ON findings (org_id, seq);
CREATE INDEX findings_last_run_idx ON findings (last_scan_run_id);
CREATE INDEX findings_accepted_idx ON findings (accepted_until) WHERE status = 'accepted';

CREATE TABLE finding_crypto_uses (
    finding_id    uuid NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    crypto_use_id uuid NOT NULL REFERENCES crypto_uses (id) ON DELETE CASCADE,
    position      integer NOT NULL,
    PRIMARY KEY (finding_id, crypto_use_id)
);
CREATE INDEX finding_crypto_uses_use_idx ON finding_crypto_uses (crypto_use_id);

CREATE TABLE finding_events (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id    uuid NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    -- NULL when the system made the change.
    actor_user_id uuid REFERENCES users (id) ON DELETE SET NULL,
    kind          text NOT NULL CHECK (kind IN ('opened', 'resolved', 'reopened', 'accepted', 'acceptance-expired')),
    note          text NOT NULL DEFAULT '',
    expires_at    timestamptz,
    created_at    timestamptz NOT NULL,
    seq           bigint GENERATED ALWAYS AS IDENTITY
);
CREATE INDEX finding_events_finding_idx ON finding_events (finding_id, seq);

CREATE TABLE readiness_snapshots (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id               uuid NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    scan_run_id          uuid NOT NULL REFERENCES scan_runs (id) ON DELETE CASCADE,
    scope                text NOT NULL CHECK (scope IN ('org', 'source', 'surface')),
    scope_ref            text NOT NULL DEFAULT '',
    readiness            double precision NOT NULL CHECK (readiness >= 0 AND readiness <= 100),
    readiness_achievable double precision NOT NULL CHECK (readiness_achievable >= 0 AND readiness_achievable <= 100),
    counts               jsonb,
    created_at           timestamptz NOT NULL,
    seq                  bigint GENERATED ALWAYS AS IDENTITY,
    UNIQUE (scan_run_id, scope, scope_ref)
);
CREATE INDEX readiness_snapshots_scope_idx ON readiness_snapshots (org_id, scope, scope_ref, seq);

-- +goose Down
DROP TABLE readiness_snapshots;
DROP TABLE finding_events;
DROP TABLE finding_crypto_uses;
DROP TABLE findings;
DROP TABLE evidence;
DROP TABLE crypto_uses;
DROP TABLE asset_links;
DROP TABLE asset_sources;
DROP TABLE assets;
DROP TABLE owners;
DROP FUNCTION drop_observation_partitions(timestamptz);
DROP FUNCTION ensure_observation_partition(timestamptz);
DROP TABLE observations;
DROP TABLE scan_runs;
DROP TABLE sources;
