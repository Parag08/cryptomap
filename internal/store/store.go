package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/model"
)

// FinishScan is how a scan run ended.
type FinishScan struct {
	Status model.ScanStatus // succeeded, failed or partial
	Counts json.RawMessage  // optional JSON object
	Error  string
	At     time.Time
}

// Acceptance is a decision to live with a finding for a while.
type Acceptance struct {
	Actor     *uuid.UUID // the user who decided; nil for the system
	Note      string     // required: why
	ExpiresAt time.Time  // required, after At
	At        time.Time
}

// AssetAttributes is a change to what a user sets on an asset. Only the
// fields whose Set flag is true are written, so two changes to different
// fields never undo each other; a nil value clears the field.
type AssetAttributes struct {
	SetOwner     bool
	OwnerID      *uuid.UUID
	SetSecrecy   bool
	SecrecyYears *int
}

// Store is the inventory: assets, their crypto uses, evidence and findings.
//
// Every method takes the organization and never reads or changes another
// organization's rows; an ID from another organization is ErrNotFound.
//
// A source, scan run, owner or user an argument names must exist in the
// organization, or the call is ErrNotFound. A scan run ID that may be
// uuid.Nil (a crypto use's or finding's last run) is then not checked.
//
// Writes are idempotent. Writing the same row again returns the row already
// stored, keeps its ID and first-seen time, and moves its last-seen time
// forward. Invalid input is ErrInvalid.
type Store interface {
	// CreateSource adds something to scan. (org, s.Kind, s.Ref) is unique: a
	// second one is ErrConflict.
	CreateSource(ctx context.Context, orgID uuid.UUID, s model.Source, at time.Time) (model.Source, error)
	// CreateScanRun queues a run of a source.
	CreateScanRun(ctx context.Context, orgID, sourceID uuid.UUID, registryVersion, rulesVersion int, at time.Time) (model.ScanRun, error)
	// StartScanRun moves a queued run to running. Any other state is ErrConflict.
	StartScanRun(ctx context.Context, orgID, runID uuid.UUID, at time.Time) (model.ScanRun, error)
	// FinishScanRun ends a running run; any other state is ErrConflict. A
	// succeeded run resolves every open or accepted finding last reported by
	// an earlier run of the same source: the source looked again and did not
	// see it. A failed or partial run resolves nothing.
	FinishScanRun(ctx context.Context, orgID, runID uuid.UUID, f FinishScan) (model.ScanRun, error)
	// UpsertOwner is keyed by (org, name).
	UpsertOwner(ctx context.Context, orgID uuid.UUID, name, email string) (model.Owner, error)

	// VerifySource records that ownership of the source was proven at the
	// given time, by model.VerifiedByDNS or model.VerifiedByFile. A source
	// already verified keeps its first time and method.
	VerifySource(ctx context.Context, orgID, id uuid.UUID, by string, at time.Time) (model.Source, error)
	// SetSourceConfig stores the source's connector credentials, already
	// encrypted (internal/secrets); nil removes them. The store never sees
	// the plaintext.
	SetSourceConfig(ctx context.Context, orgID, id uuid.UUID, sealed []byte) error
	// SetAssetAttributes changes what a user decides about an asset: its
	// owner and how long its data must stay secret.
	SetAssetAttributes(ctx context.Context, orgID, id uuid.UUID, a AssetAttributes) (model.Asset, error)

	// UpsertAsset is keyed by (org, a.Type, a.Natural). a.ID and a.OrgID are
	// ignored. A nil a.OwnerID or a.SecrecyYears keeps the stored value, so a
	// scan does not undo what SetAssetAttributes set.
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
	// accepted one stays accepted. Opening and reopening write a finding event.
	// A report with seenAt before the finding was resolved (an older run
	// reporting late) changes nothing but FirstSeen.
	UpsertFinding(ctx context.Context, orgID uuid.UUID, f model.Finding, seenAt time.Time) (model.Finding, error)
	// AcceptFinding accepts the risk of an open finding until a.ExpiresAt. A
	// finding that is not open is ErrConflict.
	AcceptFinding(ctx context.Context, orgID, findingID uuid.UUID, a Acceptance) (model.Finding, error)
	// ExpireAcceptances reopens, in every organization, the accepted findings
	// whose acceptance ended at or before now, and returns how many.
	ExpireAcceptances(ctx context.Context, now time.Time) (int, error)
	// AddReadinessSnapshot records the score of one scope after a run. There
	// is one per (run, scope, scope ref): storing it again replaces it.
	AddReadinessSnapshot(ctx context.Context, orgID uuid.UUID, s model.ReadinessSnapshot) (model.ReadinessSnapshot, error)
	// PruneObservations drops, in every organization, the calendar months (UTC)
	// of observations that ended at or before the given time, and returns how
	// many months it dropped. Evidence is untouched.
	PruneObservations(ctx context.Context, before time.Time) (int, error)

	// Source returns one source.
	Source(ctx context.Context, orgID, id uuid.UUID) (model.Source, error)
	// SourceConfig returns what SetSourceConfig stored, nil when the source
	// has none.
	SourceConfig(ctx context.Context, orgID, id uuid.UUID) ([]byte, error)
	// Sources lists sources, oldest first.
	Sources(ctx context.Context, orgID uuid.UUID) ([]model.Source, error)
	// ScanRun returns one run.
	ScanRun(ctx context.Context, orgID, id uuid.UUID) (model.ScanRun, error)
	// CountFinishedScans is the number of scans that produced a result
	// (succeeded or partial) in every organization together. It is the only
	// read that crosses organizations, and it returns nothing but the number.
	CountFinishedScans(ctx context.Context) (int64, error)
	// ScanRuns lists the runs of a source, oldest first.
	ScanRuns(ctx context.Context, orgID, sourceID uuid.UUID) ([]model.ScanRun, error)
	// Owners lists owners, oldest first.
	Owners(ctx context.Context, orgID uuid.UUID) ([]model.Owner, error)
	// FindingEvents lists the history of one finding, oldest first.
	FindingEvents(ctx context.Context, orgID, findingID uuid.UUID) ([]model.FindingEvent, error)
	// ReadinessSnapshots lists the snapshots of one scope, oldest first.
	ReadinessSnapshots(ctx context.Context, orgID uuid.UUID, scope, scopeRef string) ([]model.ReadinessSnapshot, error)

	// Asset returns one asset.
	Asset(ctx context.Context, orgID, id uuid.UUID) (model.Asset, error)
	// Assets lists assets, oldest first. An empty type lists every type.
	Assets(ctx context.Context, orgID uuid.UUID, t model.AssetType) ([]model.Asset, error)
	// AssetSources lists the sources that reported an asset, or every
	// asset's when assetID is uuid.Nil.
	AssetSources(ctx context.Context, orgID, assetID uuid.UUID) ([]model.AssetSource, error)
	// AssetLinks lists every link of the organization.
	AssetLinks(ctx context.Context, orgID uuid.UUID) ([]model.AssetLink, error)
	// CryptoUses lists crypto uses of one asset, or of every asset when
	// assetID is uuid.Nil.
	CryptoUses(ctx context.Context, orgID, assetID uuid.UUID) ([]model.CryptoUse, error)
	// Evidence lists the evidence of one crypto use, or of every crypto use
	// when cryptoUseID is uuid.Nil.
	Evidence(ctx context.Context, orgID, cryptoUseID uuid.UUID) ([]model.Evidence, error)
	// Findings lists every finding of the organization, oldest first.
	Findings(ctx context.Context, orgID uuid.UUID) ([]model.Finding, error)
	// Observations lists the observations of one scan run, in insertion order.
	Observations(ctx context.Context, orgID, scanRunID uuid.UUID) ([]model.Observation, error)
}
