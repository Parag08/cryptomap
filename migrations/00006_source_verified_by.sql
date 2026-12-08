-- +goose Up
-- How ownership of a domain source was proven: 'dns' (a TXT record on the
-- domain) or 'file' (a file served by the host itself). A file proves the one
-- host only, so a scan of such a source does not look for subdomains.
ALTER TABLE sources
    ADD COLUMN verified_by text NOT NULL DEFAULT '' CHECK (verified_by IN ('', 'dns', 'file'));
UPDATE sources SET verified_by = 'dns' WHERE verified_at IS NOT NULL AND kind = 'domain';

-- +goose Down
ALTER TABLE sources DROP COLUMN verified_by;
