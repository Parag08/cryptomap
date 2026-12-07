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
		}
		s.orgs[id] = o
	}
	return o
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", store.ErrInvalid, fmt.Sprintf(format, args...))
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
	if a.OwnerID != nil {
		id := *a.OwnerID
		c.OwnerID = &id
	}
	if a.SecrecyYears != nil {
		y := *a.SecrecyYears
		c.SecrecyYears = &y
	}
	return c
}

func copyFinding(f *model.Finding) model.Finding {
	c := *f
	c.CryptoUseIDs = slices.Clone(f.CryptoUseIDs)
	return c
}

// UpsertAsset implements store.Store.
func (s *Store) UpsertAsset(_ context.Context, orgID uuid.UUID, a model.Asset, seenAt time.Time) (model.Asset, error) {
	switch {
	case !a.Type.Valid():
		return model.Asset{}, invalid("asset type %q", a.Type)
	case a.Natural == "":
		return model.Asset{}, invalid("asset has no natural key")
	case seenAt.IsZero():
		return model.Asset{}, invalid("asset has no seen-at time")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	key := assetKey{a.Type, a.Natural}
	a.OrgID = orgID
	if id, ok := o.assetByKey[key]; ok {
		old := o.assets[id]
		a.ID, a.FirstSeen, a.LastSeen = old.ID, old.FirstSeen, old.LastSeen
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

// RecordAssetSource implements store.Store.
func (s *Store) RecordAssetSource(_ context.Context, orgID, assetID, sourceID, scanRunID uuid.UUID) error {
	if sourceID == uuid.Nil || scanRunID == uuid.Nil {
		return invalid("asset source needs a source and a scan run")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.assets[assetID]; !ok {
		return notFound("asset", assetID)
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
	switch {
	case relation == "":
		return invalid("link has no relation")
	case from == to:
		return invalid("asset %s linked to itself", from)
	case seenAt.IsZero():
		return invalid("link has no seen-at time")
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
	switch {
	case u.Algorithm == "":
		return model.CryptoUse{}, invalid("crypto use has no algorithm")
	case u.Purpose == "" || u.Status == "" || u.Context == "":
		return model.CryptoUse{}, invalid("crypto use needs a purpose, a status and a context")
	case u.Confidence < 0 || u.Confidence > 1:
		return model.CryptoUse{}, invalid("confidence %v is outside 0..1", u.Confidence)
	case seenAt.IsZero():
		return model.CryptoUse{}, invalid("crypto use has no seen-at time")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.assets[u.AssetID]; !ok {
		return model.CryptoUse{}, notFound("asset", u.AssetID)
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
	switch {
	case scanRunID == uuid.Nil:
		return uuid.Nil, invalid("observation has no scan run")
	case obs.Source == "" || obs.Kind == "":
		return uuid.Nil, invalid("observation needs a source and a kind")
	case obs.PayloadVersion < 1:
		return uuid.Nil, invalid("observation payload version %d", obs.PayloadVersion)
	case obs.ObservedAt.IsZero():
		return uuid.Nil, invalid("observation has no observed-at time")
	}
	obs.Payload = slices.Clone(obs.Payload)
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	obs.ID = uuid.New()
	o.observations = append(o.observations, observation{run: scanRunID, obs: obs})
	return obs.ID, nil
}

// SetEvidence implements store.Store.
func (s *Store) SetEvidence(_ context.Context, orgID uuid.UUID, e model.Evidence) error {
	switch {
	case e.Source == "":
		return invalid("evidence has no source")
	case e.ObservedAt.IsZero():
		return invalid("evidence has no observed-at time")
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
	switch {
	case f.RuleID == "":
		return model.Finding{}, invalid("finding has no rule")
	case f.Severity == "" || f.Wave == "":
		return model.Finding{}, invalid("finding needs a severity and a wave")
	case f.RiskScore < 0 || f.RiskScore > 100:
		return model.Finding{}, invalid("risk score %v is outside 0..100", f.RiskScore)
	case seenAt.IsZero():
		return model.Finding{}, invalid("finding has no seen-at time")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.assets[f.AssetID]; !ok {
		return model.Finding{}, notFound("asset", f.AssetID)
	}
	for _, id := range f.CryptoUseIDs {
		if u, ok := o.uses[id]; !ok {
			return model.Finding{}, notFound("crypto use", id)
		} else if u.AssetID != f.AssetID {
			return model.Finding{}, invalid("crypto use %s belongs to another asset", id)
		}
	}
	key := findingKey{f.AssetID, f.RuleID}
	f.Status = model.FindingOpen
	if id, ok := o.findingByKey[key]; ok {
		old := o.findings[id]
		f.ID, f.FirstSeen, f.LastSeen = old.ID, old.FirstSeen, old.LastSeen
		seen(&f.FirstSeen, &f.LastSeen, seenAt)
		if old.Status == model.FindingAccepted {
			f.Status = model.FindingAccepted
		}
	} else {
		f.ID, f.FirstSeen, f.LastSeen = uuid.New(), seenAt, seenAt
		o.findingByKey[key] = f.ID
		o.findingOrder = append(o.findingOrder, f.ID)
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
	if _, ok := o.assets[assetID]; !ok {
		return nil, notFound("asset", assetID)
	}
	var out []model.AssetSource
	for _, k := range o.sourceOrder {
		if k.asset == assetID {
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
	if _, ok := o.uses[cryptoUseID]; !ok {
		return nil, notFound("crypto use", cryptoUseID)
	}
	var out []model.Evidence
	for _, k := range o.evidenceOrd {
		if k.use == cryptoUseID {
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
			obs := row.obs
			obs.Payload = slices.Clone(obs.Payload)
			out = append(out, obs)
		}
	}
	return out, nil
}
