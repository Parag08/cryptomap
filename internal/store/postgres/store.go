package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/postgres/sqlcgen"
)

// Store keeps the inventory in Postgres. It passes the same conformance
// suite as the memory store.
type Store struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
	tx   pgx.Tx // non-nil inside WithTx
}

var _ store.Store = (*Store)(nil)

// NewStore returns the inventory store on pool.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, q: sqlcgen.New(pool)}
}

// Postgres error codes the store translates.
const (
	foreignKeyViolation = "23503"
	noPartition         = "23514" // a check violation; also "no partition of relation found for row"
)

// wrap gives a driver error the store's meaning. missing is what a
// statement that matched no row could not find.
func wrap(err error, op, missing string) error {
	var pg *pgconn.PgError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("%s: %s: %w", op, missing, store.ErrNotFound)
	case !errors.As(err, &pg):
		return fmt.Errorf("%s: %w", op, err)
	case pg.Code == uniqueViolation:
		return fmt.Errorf("%s: %w", op, store.ErrConflict)
	case pg.Code == foreignKeyViolation:
		// The organization, or a user, that the row points at does not exist.
		return fmt.Errorf("%s: %s: %w", op, pg.ConstraintName, store.ErrNotFound)
	case len(pg.Code) == 5 && (pg.Code[:2] == "22" || pg.Code[:2] == "23"):
		// Data the database will not hold, e.g. a NUL byte in text.
		return fmt.Errorf("%s: %s: %w", op, pg.Message, store.ErrInvalid)
	}
	return fmt.Errorf("%s: %w", op, err)
}

func ptr[T any](v T) *T { return &v }

// nilID is uuid.Nil as NULL.
func nilID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

func idOrNil(id *uuid.UUID) uuid.UUID {
	if id == nil {
		return uuid.Nil
	}
	return *id
}

// The schema's integers are 32-bit; anything larger is not a real value.
func int32Of(what string, v int) (int32, error) {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return 0, fmt.Errorf("%w: %s %d is out of range", store.ErrInvalid, what, v)
	}
	return int32(v), nil
}

func int32Ptr(what string, v *int) (*int32, error) {
	if v == nil {
		return nil, nil
	}
	n, err := int32Of(what, *v)
	return &n, err
}

func intPtr(v *int32) *int {
	if v == nil {
		return nil
	}
	return ptr(int(*v))
}

func utc(t time.Time) time.Time { return t.UTC() }

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	return ptr(t.UTC())
}

// jsonOrNil stores an empty document as NULL.
func jsonOrNil(raw json.RawMessage) []byte {
	if len(raw) == 0 {
		return nil
	}
	return raw
}

// EnsureObservationPartitions pre-creates the monthly observation partitions
// for all timestamps outside any transaction so bulk inserts inside WithTx
// never trigger in-transaction DDL locks or per-row savepoints.
func (s *Store) EnsureObservationPartitions(ctx context.Context, times []time.Time) error {
	if len(times) == 0 {
		return nil
	}
	type ym struct {
		y int
		m time.Month
	}
	seen := make(map[ym]struct{}, 2)
	poolQ := sqlcgen.New(s.pool)
	for _, t := range times {
		u := t.UTC()
		k := ym{y: u.Year(), m: u.Month()}
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		if err := poolQ.EnsureObservationPartition(ctx, u); err != nil {
			return wrap(err, "ensure observation partition", u.Format("2006-01"))
		}
	}
	return nil
}

// WithTx runs fn inside a single Read Committed Postgres transaction using a
// transaction-scoped Store. If fn returns an error the transaction is rolled
// back, leaving no partial writes or duplicated observations on job retry.
func (s *Store) WithTx(ctx context.Context, fn func(store.Store) error) error {
	if s.tx != nil {
		return fn(s)
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	txStore := &Store{pool: s.pool, q: s.q.WithTx(tx), tx: tx}
	if err := fn(txStore); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

// inTx runs fn in a Read Committed transaction, reusing the outer transaction
// when already inside WithTx.
func (s *Store) inTx(ctx context.Context, op string, fn func(q *sqlcgen.Queries) error) error {
	if s.tx != nil {
		return fn(s.q)
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("%s: begin: %w", op, err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	if err := fn(s.q.WithTx(tx)); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%s: commit: %w", op, err)
	}
	return nil
}

func toSource(s sqlcgen.Source) model.Source {
	return model.Source{
		ID: s.ID, OrgID: s.OrgID, Kind: s.Kind, Ref: s.Ref, DisplayName: s.DisplayName,
		DefaultSecrecyYears: intPtr(s.DefaultSecrecyYears), VerifyToken: s.VerifyToken,
		VerifiedAt: utcPtr(s.VerifiedAt), VerifiedBy: s.VerifiedBy, CreatedAt: utc(s.CreatedAt),
	}
}

func toRun(r sqlcgen.ScanRun) model.ScanRun {
	return model.ScanRun{
		ID: r.ID, OrgID: r.OrgID, SourceID: r.SourceID, Status: model.ScanStatus(r.Status), CreatedAt: utc(r.CreatedAt),
		StartedAt: utcPtr(r.StartedAt), FinishedAt: utcPtr(r.FinishedAt), Counts: r.Counts, Error: r.Error,
		RegistryVersion: int(r.RegistryVersion), RulesVersion: int(r.RulesVersion),
	}
}

func toAsset(a sqlcgen.Asset) (model.Asset, error) {
	out := model.Asset{
		ID: a.ID, OrgID: a.OrgID, Type: model.AssetType(a.Type), Natural: a.NaturalKey, Name: a.Name,
		Exposure: model.Exposure(a.Exposure), OwnerID: a.OwnerID, SecrecyYears: intPtr(a.SecrecyYears),
		FirstSeen: utc(a.FirstSeen), LastSeen: utc(a.LastSeen),
	}
	if err := json.Unmarshal(a.Labels, &out.Labels); err != nil {
		return model.Asset{}, fmt.Errorf("labels of asset %s: %w", a.ID, err)
	}
	if len(out.Labels) == 0 {
		out.Labels = nil
	}
	return out, nil
}

func toUse(u sqlcgen.CryptoUse) model.CryptoUse {
	return model.CryptoUse{
		ID: u.ID, AssetID: u.AssetID, Algorithm: u.Algorithm, Purpose: model.Purpose(u.Purpose),
		Status: model.QuantumStatus(u.Status), Context: u.Context, Confidence: u.Confidence,
		RegistryVersion: int(u.RegistryVersion), FirstSeen: utc(u.FirstSeen), LastSeen: utc(u.LastSeen),
		LastScanRunID: idOrNil(u.LastScanRunID),
	}
}

func toFinding(f sqlcgen.Finding, uses []uuid.UUID) (model.Finding, error) {
	out := model.Finding{
		ID: f.ID, AssetID: f.AssetID, RuleID: f.RuleID, Severity: model.Severity(f.Severity), RiskScore: f.RiskScore,
		Wave: model.Wave(f.Wave), Title: f.Title, Recommendation: f.Recommendation, Status: model.FindingStatus(f.Status),
		FirstSeen: utc(f.FirstSeen), LastSeen: utc(f.LastSeen), LastScanRunID: idOrNil(f.LastScanRunID),
		ResolvedAt: utcPtr(f.ResolvedAt), AcceptedUntil: utcPtr(f.AcceptedUntil),
	}
	if len(uses) > 0 {
		out.CryptoUseIDs = uses
	}
	if err := json.Unmarshal(f.RiskFactors, &out.RiskFactors); err != nil {
		return model.Finding{}, fmt.Errorf("risk factors of finding %s: %w", f.ID, err)
	}
	return out, nil
}

// CreateSource implements store.Store.
func (s *Store) CreateSource(ctx context.Context, orgID uuid.UUID, src model.Source, at time.Time) (model.Source, error) {
	if err := store.CheckSource(src, at); err != nil {
		return model.Source{}, err
	}
	years, err := int32Ptr("default secrecy years", src.DefaultSecrecyYears)
	if err != nil {
		return model.Source{}, err
	}
	row, err := s.q.CreateSource(ctx, sqlcgen.CreateSourceParams{
		OrgID: orgID, Kind: src.Kind, Ref: src.Ref, DisplayName: src.DisplayName, DefaultSecrecyYears: years,
		VerifyToken: src.VerifyToken, VerifiedAt: src.VerifiedAt, VerifiedBy: src.VerifiedBy, CreatedAt: at,
	})
	if err != nil {
		return model.Source{}, wrap(err, fmt.Sprintf("create source %s %s", src.Kind, src.Ref), "organization")
	}
	return toSource(row), nil
}

// Source implements store.Store.
func (s *Store) Source(ctx context.Context, orgID, id uuid.UUID) (model.Source, error) {
	row, err := s.q.GetSource(ctx, sqlcgen.GetSourceParams{OrgID: orgID, ID: id})
	if err != nil {
		return model.Source{}, wrap(err, "get source", "source "+id.String())
	}
	return toSource(row), nil
}

// VerifySource implements store.Store.
func (s *Store) VerifySource(ctx context.Context, orgID, id uuid.UUID, by string, at time.Time) (model.Source, error) {
	if at.IsZero() {
		return model.Source{}, fmt.Errorf("%w: verification time is zero", store.ErrInvalid)
	}
	if by != model.VerifiedByDNS && by != model.VerifiedByFile {
		return model.Source{}, fmt.Errorf("%w: verification method %q", store.ErrInvalid, by)
	}
	row, err := s.q.VerifySource(ctx, sqlcgen.VerifySourceParams{OrgID: orgID, ID: id, VerifiedBy: by, At: at})
	if err != nil {
		return model.Source{}, wrap(err, "verify source", "source "+id.String())
	}
	return toSource(row), nil
}

// SetSourceConfig implements store.Store.
func (s *Store) SetSourceConfig(ctx context.Context, orgID, id uuid.UUID, sealed []byte) error {
	n, err := s.q.SetSourceConfig(ctx, sqlcgen.SetSourceConfigParams{OrgID: orgID, ID: id, ConfigEncrypted: sealed})
	if err != nil {
		return wrap(err, "set source config", "")
	}
	if n == 0 {
		return fmt.Errorf("set source config: source %s: %w", id, store.ErrNotFound)
	}
	return nil
}

// SourceConfig implements store.Store.
func (s *Store) SourceConfig(ctx context.Context, orgID, id uuid.UUID) ([]byte, error) {
	sealed, err := s.q.GetSourceConfig(ctx, sqlcgen.GetSourceConfigParams{OrgID: orgID, ID: id})
	if err != nil {
		return nil, wrap(err, "get source config", "source "+id.String())
	}
	return sealed, nil
}

// Sources implements store.Store.
func (s *Store) Sources(ctx context.Context, orgID uuid.UUID) ([]model.Source, error) {
	rows, err := s.q.ListSources(ctx, orgID)
	if err != nil {
		return nil, wrap(err, "list sources", "")
	}
	var out []model.Source
	for _, r := range rows {
		out = append(out, toSource(r))
	}
	return out, nil
}

// CreateScanRun implements store.Store.
func (s *Store) CreateScanRun(ctx context.Context, orgID, sourceID uuid.UUID, registryVersion, rulesVersion int, at time.Time) (model.ScanRun, error) {
	if err := store.CheckScanRun(registryVersion, rulesVersion, at); err != nil {
		return model.ScanRun{}, err
	}
	registry, err := int32Of("registry version", registryVersion)
	if err != nil {
		return model.ScanRun{}, err
	}
	rules, err := int32Of("rules version", rulesVersion)
	if err != nil {
		return model.ScanRun{}, err
	}
	row, err := s.q.CreateScanRun(ctx, sqlcgen.CreateScanRunParams{
		OrgID: orgID, SourceID: sourceID, CreatedAt: at, RegistryVersion: registry, RulesVersion: rules,
	})
	if err != nil {
		return model.ScanRun{}, wrap(err, "create scan run", "source "+sourceID.String())
	}
	return toRun(row), nil
}

// runState explains why a state change matched no row: the run is missing,
// or it is in another state.
func runState(ctx context.Context, q *sqlcgen.Queries, orgID, runID uuid.UUID, op, want string) error {
	row, err := q.GetScanRun(ctx, sqlcgen.GetScanRunParams{OrgID: orgID, ID: runID})
	if err != nil {
		return wrap(err, op, "scan run "+runID.String())
	}
	return fmt.Errorf("%s: scan run %s is %s, not %s: %w", op, runID, row.Status, want, store.ErrConflict)
}

// StartScanRun implements store.Store.
func (s *Store) StartScanRun(ctx context.Context, orgID, runID uuid.UUID, at time.Time) (model.ScanRun, error) {
	if at.IsZero() {
		return model.ScanRun{}, fmt.Errorf("%w: scan run has no start time", store.ErrInvalid)
	}
	row, err := s.q.StartScanRun(ctx, sqlcgen.StartScanRunParams{OrgID: orgID, ID: runID, StartedAt: &at})
	if errors.Is(err, pgx.ErrNoRows) {
		return model.ScanRun{}, runState(ctx, s.q, orgID, runID, "start scan run", "queued")
	}
	if err != nil {
		return model.ScanRun{}, wrap(err, "start scan run", "")
	}
	return toRun(row), nil
}

// FinishScanRun implements store.Store. The status change, the resolutions
// and their events commit together or not at all.
func (s *Store) FinishScanRun(ctx context.Context, orgID, runID uuid.UUID, f store.FinishScan) (model.ScanRun, error) {
	if err := store.CheckFinishScan(f); err != nil {
		return model.ScanRun{}, err
	}
	const op = "finish scan run"
	var run model.ScanRun
	err := s.inTx(ctx, op, func(q *sqlcgen.Queries) error {
		row, err := q.FinishScanRun(ctx, sqlcgen.FinishScanRunParams{
			OrgID: orgID, ID: runID, Status: string(f.Status), FinishedAt: &f.At, Counts: jsonOrNil(f.Counts), Error: f.Error,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return runState(ctx, q, orgID, runID, op, "running")
		}
		if err != nil {
			return wrap(err, op, "")
		}
		run = toRun(row)
		if f.Status != model.ScanSucceeded {
			return nil
		}
		resolved, err := q.ResolveUnseenFindings(ctx, sqlcgen.ResolveUnseenFindingsParams{OrgID: orgID, ScanRunID: runID, ResolvedAt: f.At})
		if err != nil {
			return wrap(err, "resolve unseen findings", "")
		}
		return wrap(q.AddFindingEvents(ctx, sqlcgen.AddFindingEventsParams{
			FindingIds: resolved, Kind: string(model.EventResolved), CreatedAt: f.At,
		}), "record resolved findings", "")
	})
	return run, err
}

// ScanRun implements store.Store.
func (s *Store) ScanRun(ctx context.Context, orgID, id uuid.UUID) (model.ScanRun, error) {
	row, err := s.q.GetScanRun(ctx, sqlcgen.GetScanRunParams{OrgID: orgID, ID: id})
	if err != nil {
		return model.ScanRun{}, wrap(err, "get scan run", "scan run "+id.String())
	}
	return toRun(row), nil
}

// CountFinishedScans implements store.Store.
func (s *Store) CountFinishedScans(ctx context.Context) (int64, error) {
	n, err := s.q.CountFinishedScans(ctx)
	if err != nil {
		return 0, wrap(err, "count finished scans", "")
	}
	return n, nil
}

// ScanRuns implements store.Store.
func (s *Store) ScanRuns(ctx context.Context, orgID, sourceID uuid.UUID) ([]model.ScanRun, error) {
	if _, err := s.Source(ctx, orgID, sourceID); err != nil {
		return nil, err
	}
	rows, err := s.q.ListScanRuns(ctx, sqlcgen.ListScanRunsParams{OrgID: orgID, SourceID: sourceID})
	if err != nil {
		return nil, wrap(err, "list scan runs", "")
	}
	var out []model.ScanRun
	for _, r := range rows {
		out = append(out, toRun(r))
	}
	return out, nil
}

// UpsertOwner implements store.Store.
func (s *Store) UpsertOwner(ctx context.Context, orgID uuid.UUID, name, email string) (model.Owner, error) {
	if err := store.CheckOwner(name); err != nil {
		return model.Owner{}, err
	}
	row, err := s.q.UpsertOwner(ctx, sqlcgen.UpsertOwnerParams{OrgID: orgID, Name: name, Email: email})
	if err != nil {
		return model.Owner{}, wrap(err, "store owner "+name, "organization")
	}
	return model.Owner{ID: row.ID, OrgID: row.OrgID, Name: row.Name, Email: row.Email}, nil
}

// Owners implements store.Store.
func (s *Store) Owners(ctx context.Context, orgID uuid.UUID) ([]model.Owner, error) {
	rows, err := s.q.ListOwners(ctx, orgID)
	if err != nil {
		return nil, wrap(err, "list owners", "")
	}
	var out []model.Owner
	for _, r := range rows {
		out = append(out, model.Owner{ID: r.ID, OrgID: r.OrgID, Name: r.Name, Email: r.Email})
	}
	return out, nil
}

// UpsertAsset implements store.Store.
func (s *Store) UpsertAsset(ctx context.Context, orgID uuid.UUID, a model.Asset, seenAt time.Time) (model.Asset, error) {
	if err := store.CheckAsset(a, seenAt); err != nil {
		return model.Asset{}, err
	}
	years, err := int32Ptr("secrecy years", a.SecrecyYears)
	if err != nil {
		return model.Asset{}, err
	}
	labels := []byte("{}")
	if len(a.Labels) > 0 {
		if labels, err = json.Marshal(a.Labels); err != nil {
			return model.Asset{}, fmt.Errorf("%w: asset labels: %v", store.ErrInvalid, err)
		}
	}
	op := fmt.Sprintf("store asset %s %s", a.Type, a.Natural)
	row, err := s.q.UpsertAsset(ctx, sqlcgen.UpsertAssetParams{
		OrgID: orgID, Type: string(a.Type), NaturalKey: a.Natural, Name: a.Name, Exposure: string(a.Exposure),
		OwnerID: a.OwnerID, SecrecyYears: years, Labels: labels, SeenAt: seenAt,
	})
	if err != nil {
		return model.Asset{}, wrap(err, op, "owner")
	}
	return toAsset(row)
}

// SetAssetAttributes implements store.Store.
func (s *Store) SetAssetAttributes(ctx context.Context, orgID, id uuid.UUID, a store.AssetAttributes) (model.Asset, error) {
	if a.SetSecrecy && a.SecrecyYears != nil && *a.SecrecyYears < 0 {
		return model.Asset{}, fmt.Errorf("%w: secrecy of %d years", store.ErrInvalid, *a.SecrecyYears)
	}
	years, err := int32Ptr("secrecy years", a.SecrecyYears)
	if err != nil {
		return model.Asset{}, err
	}
	row, err := s.q.SetAssetAttributes(ctx, sqlcgen.SetAssetAttributesParams{
		OrgID: orgID, ID: id, SetOwner: a.SetOwner, OwnerID: a.OwnerID, SetSecrecy: a.SetSecrecy, SecrecyYears: years,
	})
	if err != nil {
		return model.Asset{}, wrap(err, "set asset attributes", "asset "+id.String()+" or its owner")
	}
	return toAsset(row)
}

// Asset implements store.Store.
func (s *Store) Asset(ctx context.Context, orgID, id uuid.UUID) (model.Asset, error) {
	row, err := s.q.GetAsset(ctx, sqlcgen.GetAssetParams{OrgID: orgID, ID: id})
	if err != nil {
		return model.Asset{}, wrap(err, "get asset", "asset "+id.String())
	}
	return toAsset(row)
}

// Assets implements store.Store.
func (s *Store) Assets(ctx context.Context, orgID uuid.UUID, t model.AssetType) ([]model.Asset, error) {
	rows, err := s.q.ListAssets(ctx, sqlcgen.ListAssetsParams{OrgID: orgID, Type: string(t)})
	if err != nil {
		return nil, wrap(err, "list assets", "")
	}
	var out []model.Asset
	for _, r := range rows {
		a, err := toAsset(r)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// RecordAssetSource implements store.Store.
func (s *Store) RecordAssetSource(ctx context.Context, orgID, assetID, sourceID, scanRunID uuid.UUID) error {
	if err := store.CheckAssetSource(sourceID, scanRunID); err != nil {
		return err
	}
	n, err := s.q.RecordAssetSource(ctx, sqlcgen.RecordAssetSourceParams{
		OrgID: orgID, AssetID: assetID, ScanRunID: scanRunID, SourceID: sourceID,
	})
	if err != nil {
		return wrap(err, "record asset source", "")
	}
	if n == 0 {
		return fmt.Errorf("record asset source: asset %s, or run %s of source %s: %w", assetID, scanRunID, sourceID, store.ErrNotFound)
	}
	return nil
}

// AssetSources implements store.Store.
func (s *Store) AssetSources(ctx context.Context, orgID, assetID uuid.UUID) ([]model.AssetSource, error) {
	var rows []sqlcgen.AssetSource
	if assetID == uuid.Nil {
		all, err := s.q.ListAllAssetSources(ctx, orgID)
		if err != nil {
			return nil, wrap(err, "list asset sources", "")
		}
		rows = all
	} else {
		if _, err := s.Asset(ctx, orgID, assetID); err != nil {
			return nil, err
		}
		one, err := s.q.ListAssetSources(ctx, sqlcgen.ListAssetSourcesParams{OrgID: orgID, AssetID: assetID})
		if err != nil {
			return nil, wrap(err, "list asset sources", "")
		}
		rows = one
	}
	var out []model.AssetSource
	for _, r := range rows {
		out = append(out, model.AssetSource{
			AssetID: r.AssetID, SourceID: r.SourceID, FirstScanRunID: r.FirstScanRunID, LastScanRunID: r.LastScanRunID,
		})
	}
	return out, nil
}

// LinkAssets implements store.Store.
func (s *Store) LinkAssets(ctx context.Context, orgID, from, to uuid.UUID, relation string, seenAt time.Time) error {
	if err := store.CheckLink(from, to, relation, seenAt); err != nil {
		return err
	}
	n, err := s.q.LinkAssets(ctx, sqlcgen.LinkAssetsParams{OrgID: orgID, FromAsset: from, ToAsset: to, Relation: relation, SeenAt: seenAt})
	if err != nil {
		return wrap(err, "link assets", "")
	}
	if n == 0 {
		return fmt.Errorf("link assets: asset %s or %s: %w", from, to, store.ErrNotFound)
	}
	return nil
}

// AssetLinks implements store.Store.
func (s *Store) AssetLinks(ctx context.Context, orgID uuid.UUID) ([]model.AssetLink, error) {
	rows, err := s.q.ListAssetLinks(ctx, orgID)
	if err != nil {
		return nil, wrap(err, "list asset links", "")
	}
	var out []model.AssetLink
	for _, r := range rows {
		out = append(out, model.AssetLink{
			From: r.FromAsset, To: r.ToAsset, Relation: r.Relation, FirstSeen: utc(r.FirstSeen), LastSeen: utc(r.LastSeen),
		})
	}
	return out, nil
}

// UpsertCryptoUse implements store.Store.
func (s *Store) UpsertCryptoUse(ctx context.Context, orgID uuid.UUID, u model.CryptoUse, seenAt time.Time) (model.CryptoUse, error) {
	if err := store.CheckCryptoUse(u, seenAt); err != nil {
		return model.CryptoUse{}, err
	}
	version, err := int32Of("registry version", u.RegistryVersion)
	if err != nil {
		return model.CryptoUse{}, err
	}
	row, err := s.q.UpsertCryptoUse(ctx, sqlcgen.UpsertCryptoUseParams{
		OrgID: orgID, AssetID: u.AssetID, Algorithm: u.Algorithm, Purpose: string(u.Purpose), Status: string(u.Status),
		Context: u.Context, Confidence: u.Confidence, RegistryVersion: version, SeenAt: seenAt,
		LastScanRunID: nilID(u.LastScanRunID),
	})
	if err != nil {
		return model.CryptoUse{}, wrap(err, "store crypto use "+u.Algorithm,
			fmt.Sprintf("asset %s or scan run %s", u.AssetID, u.LastScanRunID))
	}
	return toUse(row), nil
}

// CryptoUses implements store.Store.
func (s *Store) CryptoUses(ctx context.Context, orgID, assetID uuid.UUID) ([]model.CryptoUse, error) {
	if assetID != uuid.Nil {
		if _, err := s.Asset(ctx, orgID, assetID); err != nil {
			return nil, err
		}
	}
	rows, err := s.q.ListCryptoUses(ctx, sqlcgen.ListCryptoUsesParams{OrgID: orgID, AssetID: nilID(assetID)})
	if err != nil {
		return nil, wrap(err, "list crypto uses", "")
	}
	var out []model.CryptoUse
	for _, r := range rows {
		out = append(out, toUse(r))
	}
	return out, nil
}

// AddObservation implements store.Store. The month's partition is created
// the first time an observation needs it.
func (s *Store) AddObservation(ctx context.Context, orgID, scanRunID uuid.UUID, o model.Observation) (uuid.UUID, error) {
	if err := store.CheckObservation(scanRunID, o); err != nil {
		return uuid.Nil, err
	}
	subject, err := json.Marshal(o.Subject)
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: observation subject: %v", store.ErrInvalid, err)
	}
	version, err := int32Of("payload version", o.PayloadVersion)
	if err != nil {
		return uuid.Nil, err
	}
	arg := sqlcgen.AddObservationParams{
		OrgID: orgID, ScanRunID: scanRunID, Source: o.Source, Kind: string(o.Kind), PayloadVersion: version,
		Subject: subject, Payload: jsonOrNil(o.Payload), ObservedAt: o.ObservedAt,
	}
	id, err := s.q.AddObservation(ctx, arg)
	if s.tx == nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == noPartition && pg.ConstraintName == "" {
			if err := s.q.EnsureObservationPartition(ctx, o.ObservedAt); err != nil {
				return uuid.Nil, wrap(err, "create observation partition", "")
			}
			id, err = s.q.AddObservation(ctx, arg)
		}
	}
	if err != nil {
		return uuid.Nil, wrap(err, "store observation", "scan run "+scanRunID.String())
	}
	return id, nil
}

// Observations implements store.Store.
func (s *Store) Observations(ctx context.Context, orgID, scanRunID uuid.UUID) ([]model.Observation, error) {
	rows, err := s.q.ListObservations(ctx, sqlcgen.ListObservationsParams{OrgID: orgID, ScanRunID: scanRunID})
	if err != nil {
		return nil, wrap(err, "list observations", "")
	}
	var out []model.Observation
	for _, r := range rows {
		o := model.Observation{
			ID: r.ID, Source: r.Source, ObservedAt: utc(r.ObservedAt), Kind: model.ObsKind(r.Kind),
			PayloadVersion: int(r.PayloadVersion), Payload: r.Payload,
		}
		if err := json.Unmarshal(r.Subject, &o.Subject); err != nil {
			return nil, fmt.Errorf("subject of observation %s: %w", r.ID, err)
		}
		out = append(out, o)
	}
	return out, nil
}

// PruneObservations implements store.Store.
func (s *Store) PruneObservations(ctx context.Context, before time.Time) (int, error) {
	n, err := s.q.DropObservationPartitions(ctx, before)
	if err != nil {
		return 0, wrap(err, "prune observations", "")
	}
	return int(n), nil
}

// SetEvidence implements store.Store.
func (s *Store) SetEvidence(ctx context.Context, orgID uuid.UUID, e model.Evidence) error {
	if err := store.CheckEvidence(e); err != nil {
		return err
	}
	n, err := s.q.SetEvidence(ctx, sqlcgen.SetEvidenceParams{
		OrgID: orgID, CryptoUseID: e.CryptoUseID, Source: e.Source, ObservationID: nilID(e.ObservationID),
		ObservedAt: e.ObservedAt, Excerpt: jsonOrNil(e.Excerpt),
	})
	if err != nil {
		return wrap(err, "store evidence", "")
	}
	if n > 0 {
		return nil
	}
	// Nothing written: the crypto use is missing, or newer evidence is already stored.
	return s.useExists(ctx, orgID, e.CryptoUseID)
}

func (s *Store) useExists(ctx context.Context, orgID, id uuid.UUID) error {
	exists, err := s.q.CryptoUseExists(ctx, sqlcgen.CryptoUseExistsParams{OrgID: orgID, ID: id})
	if err != nil {
		return wrap(err, "find crypto use", "")
	}
	if !exists {
		return fmt.Errorf("crypto use %s: %w", id, store.ErrNotFound)
	}
	return nil
}

// Evidence implements store.Store.
func (s *Store) Evidence(ctx context.Context, orgID, cryptoUseID uuid.UUID) ([]model.Evidence, error) {
	if cryptoUseID != uuid.Nil {
		if err := s.useExists(ctx, orgID, cryptoUseID); err != nil {
			return nil, err
		}
	}
	rows, err := s.q.ListEvidence(ctx, sqlcgen.ListEvidenceParams{OrgID: orgID, CryptoUseID: nilID(cryptoUseID)})
	if err != nil {
		return nil, wrap(err, "list evidence", "")
	}
	var out []model.Evidence
	for _, r := range rows {
		out = append(out, model.Evidence{
			ID: r.ID, CryptoUseID: r.CryptoUseID, Source: r.Source, ObservationID: idOrNil(r.ObservationID),
			ObservedAt: utc(r.ObservedAt), Excerpt: r.Excerpt,
		})
	}
	return out, nil
}
