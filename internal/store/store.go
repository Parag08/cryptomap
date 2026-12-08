package store

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/model"
)

// Store is the inventory: assets, their crypto uses, evidence and findings.
//
// Every method takes the organization and never reads or changes another
// organization's rows; an ID from another organization is ErrNotFound.
//
// Writes are idempotent. Writing the same row again returns the row already
// stored, keeps its ID and first-seen time, and moves its last-seen time
// forward. Invalid input is ErrInvalid.
type Store interface {
	// UpsertAsset is keyed by (org, a.Type, a.Natural). a.ID and a.OrgID are ignored.
	UpsertAsset(ctx context.Context, orgID uuid.UUID, a model.Asset, seenAt time.Time) (model.Asset, error)
	// RecordAssetSource notes that a run of a source reported the asset. The
	// first run is kept, the last run is replaced.
	RecordAssetSource(ctx context.Context, orgID, assetID, sourceID, scanRunID uuid.UUID) error
	// LinkAssets is keyed by (from, to, relation).
	LinkAssets(ctx context.Context, orgID, from, to uuid.UUID, relation string, seenAt time.Time) error
	// UpsertCryptoUse is keyed by (u.AssetID, u.Algorithm, u.Purpose, u.Context).
	UpsertCryptoUse(ctx context.Context, orgID uuid.UUID, u model.CryptoUse, seenAt time.Time) (model.CryptoUse, error)
	// AddObservation appends a raw observation and returns its new ID, which
	// Observations reports back; o.ID is ignored.
	// Observations are never deduplicated.
	AddObservation(ctx context.Context, orgID, scanRunID uuid.UUID, o model.Observation) (uuid.UUID, error)
	// SetEvidence keeps one row per (e.CryptoUseID, e.Source): the latest.
	SetEvidence(ctx context.Context, orgID uuid.UUID, e model.Evidence) error
	// UpsertFinding is keyed by (f.AssetID, f.RuleID). f.Status is ignored: a
	// new finding is open, a resolved one seen again is reopened, and an
	// accepted one stays accepted. (Resolving and accepting arrive in Week 2,
	// with the conformance tests for this rule.)
	UpsertFinding(ctx context.Context, orgID uuid.UUID, f model.Finding, seenAt time.Time) (model.Finding, error)

	// Asset returns one asset.
	Asset(ctx context.Context, orgID, id uuid.UUID) (model.Asset, error)
	// Assets lists assets, oldest first. An empty type lists every type.
	Assets(ctx context.Context, orgID uuid.UUID, t model.AssetType) ([]model.Asset, error)
	// AssetSources lists the sources that reported an asset.
	AssetSources(ctx context.Context, orgID, assetID uuid.UUID) ([]model.AssetSource, error)
	// AssetLinks lists every link of the organization.
	AssetLinks(ctx context.Context, orgID uuid.UUID) ([]model.AssetLink, error)
	// CryptoUses lists crypto uses of one asset, or of every asset when
	// assetID is uuid.Nil.
	CryptoUses(ctx context.Context, orgID, assetID uuid.UUID) ([]model.CryptoUse, error)
	// Evidence lists the evidence of one crypto use.
	Evidence(ctx context.Context, orgID, cryptoUseID uuid.UUID) ([]model.Evidence, error)
	// Findings lists every finding of the organization, oldest first.
	Findings(ctx context.Context, orgID uuid.UUID) ([]model.Finding, error)
	// Observations lists the observations of one scan run, in insertion order.
	Observations(ctx context.Context, orgID, scanRunID uuid.UUID) ([]model.Observation, error)
}
