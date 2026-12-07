package memory

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
)

type assetKey struct {
	typ     model.AssetType
	natural string
}

type useKey struct {
	asset     uuid.UUID
	algorithm string
	purpose   model.Purpose
	context   string
}

type findingKey struct {
	asset uuid.UUID
	rule  string
}

type linkKey struct {
	from, to uuid.UUID
	relation string
}

type sourceKey struct{ asset, source uuid.UUID }

type evidenceKey struct {
	use    uuid.UUID
	source string
}

type observation struct {
	run uuid.UUID
	obs model.Observation
}

// org holds one organization's rows. Nothing is shared between organizations.
// The *Order slices keep insertion order for listing.
type org struct {
	assets       map[uuid.UUID]*model.Asset
	assetByKey   map[assetKey]uuid.UUID
	assetOrder   []uuid.UUID
	sources      map[sourceKey]*model.AssetSource
	sourceOrder  []sourceKey
	links        map[linkKey]*model.AssetLink
	linkOrder    []linkKey
	uses         map[uuid.UUID]*model.CryptoUse
	useByKey     map[useKey]uuid.UUID
	useOrder     []uuid.UUID
	evidence     map[evidenceKey]*model.Evidence
	evidenceOrd  []evidenceKey
	findings     map[uuid.UUID]*model.Finding
	findingByKey map[findingKey]uuid.UUID
	findingOrder []uuid.UUID
	observations []observation
	srcs         map[uuid.UUID]*model.Source
	srcOrder     []uuid.UUID
	srcConfig    map[uuid.UUID][]byte // sealed connector credentials
	runs         map[uuid.UUID]*model.ScanRun
	runOrder     []uuid.UUID
	owners       map[string]*model.Owner
	ownerOrder   []string
	events       []model.FindingEvent
	snapshots    []model.ReadinessSnapshot
}

// Store is the in-memory store.Store. It is safe for concurrent use and
// behaves like the Postgres store, including its unique keys.
type Store struct {
	mu   sync.Mutex
	orgs map[uuid.UUID]*org
}

var _ store.Store = (*Store)(nil)

// New returns an empty store.
func New() *Store {
	return &Store{orgs: map[uuid.UUID]*org{}}
}

// org returns the organization's rows, creating the set on first use. The
// caller holds s.mu.
func (s *Store) org(id uuid.UUID) *org {
	o, ok := s.orgs[id]
	if !ok {
		o = &org{
			assets: map[uuid.UUID]*model.Asset{}, assetByKey: map[assetKey]uuid.UUID{},
			sources: map[sourceKey]*model.AssetSource{}, links: map[linkKey]*model.AssetLink{},
			uses: map[uuid.UUID]*model.CryptoUse{}, useByKey: map[useKey]uuid.UUID{},
			evidence: map[evidenceKey]*model.Evidence{},
			findings: map[uuid.UUID]*model.Finding{}, findingByKey: map[findingKey]uuid.UUID{},
			srcs: map[uuid.UUID]*model.Source{}, srcConfig: map[uuid.UUID][]byte{}, runs: map[uuid.UUID]*model.ScanRun{}, owners: map[string]*model.Owner{},
		}
		s.orgs[id] = o
	}
	return o
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", store.ErrInvalid, fmt.Sprintf(format, args...))
}

func ptr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// run returns the scan run, or ErrNotFound. uuid.Nil is "no run" when
// optional. The caller holds s.mu.
func (o *org) run(id uuid.UUID, optional bool) (*model.ScanRun, error) {
	if optional && id == uuid.Nil {
		return nil, nil
	}
	r, ok := o.runs[id]
	if !ok {
		return nil, notFound("scan run", id)
	}
	return r, nil
}

func notFound(what string, id uuid.UUID) error {
	return fmt.Errorf("%s %s: %w", what, id, store.ErrNotFound)
}

// seen widens [first, last] to include at.
func seen(first, last *time.Time, at time.Time) {
	if at.Before(*first) {
		*first = at
	}
	if at.After(*last) {
		*last = at
	}
}

func copyAsset(a *model.Asset) model.Asset {
	c := *a
	c.Labels = maps.Clone(a.Labels)
	c.OwnerID, c.SecrecyYears = ptr(a.OwnerID), ptr(a.SecrecyYears)
	return c
}

func copyFinding(f *model.Finding) model.Finding {
	c := *f
	c.CryptoUseIDs = slices.Clone(f.CryptoUseIDs)
	c.ResolvedAt, c.AcceptedUntil = ptr(f.ResolvedAt), ptr(f.AcceptedUntil)
	return c
}

// UpsertAsset implements store.Store.
func (s *Store) UpsertAsset(_ context.Context, orgID uuid.UUID, a model.Asset, seenAt time.Time) (model.Asset, error) {
	if err := store.CheckAsset(a, seenAt); err != nil {
		return model.Asset{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if a.OwnerID != nil && !slices.ContainsFunc(slices.Collect(maps.Values(o.owners)), func(w *model.Owner) bool { return w.ID == *a.OwnerID }) {
		return model.Asset{}, notFound("owner", *a.OwnerID)
	}
	key := assetKey{a.Type, a.Natural}
	a.OrgID = orgID
	if id, ok := o.assetByKey[key]; ok {
		old := o.assets[id]
		a.ID, a.FirstSeen, a.LastSeen = old.ID, old.FirstSeen, old.LastSeen
		if a.OwnerID == nil {
			a.OwnerID = old.OwnerID
		}
		if a.SecrecyYears == nil {
			a.SecrecyYears = old.SecrecyYears
		}
		seen(&a.FirstSeen, &a.LastSeen, seenAt)
	} else {
		a.ID, a.FirstSeen, a.LastSeen = uuid.New(), seenAt, seenAt
		o.assetByKey[key] = a.ID
		o.assetOrder = append(o.assetOrder, a.ID)
	}
	stored := copyAsset(&a)
	o.assets[a.ID] = &stored
	return copyAsset(&stored), nil
}

// SetAssetAttributes implements store.Store.
func (s *Store) SetAssetAttributes(_ context.Context, orgID, id uuid.UUID, a store.AssetAttributes) (model.Asset, error) {
	if a.SetSecrecy && a.SecrecyYears != nil && *a.SecrecyYears < 0 {
		return model.Asset{}, fmt.Errorf("%w: secrecy of %d years", store.ErrInvalid, *a.SecrecyYears)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	asset, ok := o.assets[id]
	if !ok {
		return model.Asset{}, notFound("asset", id)
	}
	if a.SetOwner && a.OwnerID != nil && !slices.ContainsFunc(slices.Collect(maps.Values(o.owners)), func(w *model.Owner) bool { return w.ID == *a.OwnerID }) {
		return model.Asset{}, notFound("owner", *a.OwnerID)
	}
	if a.SetOwner {
		asset.OwnerID = ptr(a.OwnerID)
	}
	if a.SetSecrecy {
		asset.SecrecyYears = ptr(a.SecrecyYears)
	}
	return copyAsset(asset), nil
}

// RecordAssetSource implements store.Store.
func (s *Store) RecordAssetSource(_ context.Context, orgID, assetID, sourceID, scanRunID uuid.UUID) error {
	if err := store.CheckAssetSource(sourceID, scanRunID); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.assets[assetID]; !ok {
		return notFound("asset", assetID)
	}
	if _, ok := o.srcs[sourceID]; !ok {
		return notFound("source", sourceID)
	}
	if r, err := o.run(scanRunID, false); err != nil {
		return err
	} else if r.SourceID != sourceID {
		return fmt.Errorf("scan run %s of source %s: %w", scanRunID, sourceID, store.ErrNotFound)
	}
	key := sourceKey{assetID, sourceID}
	if row, ok := o.sources[key]; ok {
		row.LastScanRunID = scanRunID
		return nil
	}
	o.sources[key] = &model.AssetSource{AssetID: assetID, SourceID: sourceID, FirstScanRunID: scanRunID, LastScanRunID: scanRunID}
	o.sourceOrder = append(o.sourceOrder, key)
	return nil
}

// LinkAssets implements store.Store.
func (s *Store) LinkAssets(_ context.Context, orgID, from, to uuid.UUID, relation string, seenAt time.Time) error {
	if err := store.CheckLink(from, to, relation, seenAt); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	for _, id := range []uuid.UUID{from, to} {
		if _, ok := o.assets[id]; !ok {
			return notFound("asset", id)
		}
	}
	key := linkKey{from, to, relation}
	if l, ok := o.links[key]; ok {
		seen(&l.FirstSeen, &l.LastSeen, seenAt)
		return nil
	}
	o.links[key] = &model.AssetLink{From: from, To: to, Relation: relation, FirstSeen: seenAt, LastSeen: seenAt}
	o.linkOrder = append(o.linkOrder, key)
	return nil
}

// UpsertCryptoUse implements store.Store.
func (s *Store) UpsertCryptoUse(_ context.Context, orgID uuid.UUID, u model.CryptoUse, seenAt time.Time) (model.CryptoUse, error) {
	if err := store.CheckCryptoUse(u, seenAt); err != nil {
		return model.CryptoUse{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.assets[u.AssetID]; !ok {
		return model.CryptoUse{}, notFound("asset", u.AssetID)
	}
	if _, err := o.run(u.LastScanRunID, true); err != nil {
		return model.CryptoUse{}, err
	}
	key := useKey{u.AssetID, u.Algorithm, u.Purpose, u.Context}
	if id, ok := o.useByKey[key]; ok {
		old := o.uses[id]
		u.ID, u.FirstSeen, u.LastSeen = old.ID, old.FirstSeen, old.LastSeen
		seen(&u.FirstSeen, &u.LastSeen, seenAt)
	} else {
		u.ID, u.FirstSeen, u.LastSeen = uuid.New(), seenAt, seenAt
		o.useByKey[key] = u.ID
		o.useOrder = append(o.useOrder, u.ID)
	}
	o.uses[u.ID] = &u
	return u, nil
}

// AddObservation implements store.Store.
func (s *Store) AddObservation(_ context.Context, orgID, scanRunID uuid.UUID, obs model.Observation) (uuid.UUID, error) {
	if err := store.CheckObservation(scanRunID, obs); err != nil {
		return uuid.Nil, err
	}
	obs.Payload = slices.Clone(obs.Payload)
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, err := o.run(scanRunID, false); err != nil {
		return uuid.Nil, err
	}
	obs.ID = uuid.New()
	o.observations = append(o.observations, observation{run: scanRunID, obs: obs})
	return obs.ID, nil
}

// SetEvidence implements store.Store.
func (s *Store) SetEvidence(_ context.Context, orgID uuid.UUID, e model.Evidence) error {
	if err := store.CheckEvidence(e); err != nil {
		return err
	}
	e.Excerpt = slices.Clone(e.Excerpt)
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.uses[e.CryptoUseID]; !ok {
		return notFound("crypto use", e.CryptoUseID)
	}
	key := evidenceKey{e.CryptoUseID, e.Source}
	if old, ok := o.evidence[key]; ok {
		// Latest wins; a late-arriving older excerpt changes nothing.
		if e.ObservedAt.Before(old.ObservedAt) {
			return nil
		}
		e.ID = old.ID
	} else {
		e.ID = uuid.New()
		o.evidenceOrd = append(o.evidenceOrd, key)
	}
	o.evidence[key] = &e
	return nil
}

// UpsertFinding implements store.Store.
func (s *Store) UpsertFinding(_ context.Context, orgID uuid.UUID, f model.Finding, seenAt time.Time) (model.Finding, error) {
	if err := store.CheckFinding(f, seenAt); err != nil {
		return model.Finding{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.assets[f.AssetID]; !ok {
		return model.Finding{}, notFound("asset", f.AssetID)
	}
	if _, err := o.run(f.LastScanRunID, true); err != nil {
		return model.Finding{}, err
	}
	for _, id := range f.CryptoUseIDs {
		if u, ok := o.uses[id]; !ok {
			return model.Finding{}, notFound("crypto use", id)
		} else if u.AssetID != f.AssetID {
			return model.Finding{}, invalid("crypto use %s belongs to another asset", id)
		}
	}
	key := findingKey{f.AssetID, f.RuleID}
	f.Status, f.ResolvedAt, f.AcceptedUntil = model.FindingOpen, nil, nil
	f.CryptoUseIDs = dedupe(f.CryptoUseIDs)
	if id, ok := o.findingByKey[key]; ok {
		old := o.findings[id]
		if old.ResolvedAt != nil && seenAt.Before(*old.ResolvedAt) {
			// Reported before it was resolved: it only proves it existed earlier.
			if seenAt.Before(old.FirstSeen) {
				old.FirstSeen = seenAt
			}
			return copyFinding(old), nil
		}
		f.ID, f.FirstSeen, f.LastSeen = old.ID, old.FirstSeen, old.LastSeen
		seen(&f.FirstSeen, &f.LastSeen, seenAt)
		switch old.Status {
		case model.FindingAccepted:
			f.Status, f.AcceptedUntil = model.FindingAccepted, old.AcceptedUntil
		case model.FindingResolved:
			o.event(f.ID, model.EventReopened, seenAt)
		}
	} else {
		f.ID, f.FirstSeen, f.LastSeen = uuid.New(), seenAt, seenAt
		o.findingByKey[key] = f.ID
		o.findingOrder = append(o.findingOrder, f.ID)
		o.event(f.ID, model.EventOpened, seenAt)
	}
	stored := copyFinding(&f)
	o.findings[f.ID] = &stored
	return copyFinding(&stored), nil
}

// Asset implements store.Store.
func (s *Store) Asset(_ context.Context, orgID, id uuid.UUID) (model.Asset, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.org(orgID).assets[id]
	if !ok {
		return model.Asset{}, notFound("asset", id)
	}
	return copyAsset(a), nil
}

// Assets implements store.Store.
func (s *Store) Assets(_ context.Context, orgID uuid.UUID, t model.AssetType) ([]model.Asset, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	var out []model.Asset
	for _, id := range o.assetOrder {
		if a := o.assets[id]; t == "" || a.Type == t {
			out = append(out, copyAsset(a))
		}
	}
	return out, nil
}

// AssetSources implements store.Store.
func (s *Store) AssetSources(_ context.Context, orgID, assetID uuid.UUID) ([]model.AssetSource, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.assets[assetID]; !ok && assetID != uuid.Nil {
		return nil, notFound("asset", assetID)
	}
	var out []model.AssetSource
	for _, k := range o.sourceOrder {
		if assetID == uuid.Nil || k.asset == assetID {
			out = append(out, *o.sources[k])
		}
	}
	return out, nil
}

// AssetLinks implements store.Store.
func (s *Store) AssetLinks(_ context.Context, orgID uuid.UUID) ([]model.AssetLink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	var out []model.AssetLink
	for _, k := range o.linkOrder {
		out = append(out, *o.links[k])
	}
	return out, nil
}

// CryptoUses implements store.Store.
func (s *Store) CryptoUses(_ context.Context, orgID, assetID uuid.UUID) ([]model.CryptoUse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if assetID != uuid.Nil {
		if _, ok := o.assets[assetID]; !ok {
			return nil, notFound("asset", assetID)
		}
	}
	var out []model.CryptoUse
	for _, id := range o.useOrder {
		if u := o.uses[id]; assetID == uuid.Nil || u.AssetID == assetID {
			out = append(out, *u)
		}
	}
	return out, nil
}

// Evidence implements store.Store.
func (s *Store) Evidence(_ context.Context, orgID, cryptoUseID uuid.UUID) ([]model.Evidence, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.uses[cryptoUseID]; !ok && cryptoUseID != uuid.Nil {
		return nil, notFound("crypto use", cryptoUseID)
	}
	var out []model.Evidence
	for _, k := range o.evidenceOrd {
		if cryptoUseID == uuid.Nil || k.use == cryptoUseID {
			e := *o.evidence[k]
			e.Excerpt = slices.Clone(e.Excerpt)
			out = append(out, e)
		}
	}
	return out, nil
}

// Findings implements store.Store.
func (s *Store) Findings(_ context.Context, orgID uuid.UUID) ([]model.Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	var out []model.Finding
	for _, id := range o.findingOrder {
		out = append(out, copyFinding(o.findings[id]))
	}
	return out, nil
}

// Observations implements store.Store.
func (s *Store) Observations(_ context.Context, orgID, scanRunID uuid.UUID) ([]model.Observation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []model.Observation
	for _, row := range s.org(orgID).observations {
		if row.run == scanRunID {
			obs := row.obs // the ID is the one AddObservation returned
			obs.Payload = slices.Clone(obs.Payload)
			out = append(out, obs)
		}
	}
	return out, nil
}
