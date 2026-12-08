package memory

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
)

func dedupe(ids []uuid.UUID) []uuid.UUID {
	var out []uuid.UUID
	for _, id := range ids {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// event appends a system-made entry to a finding's history. The caller holds s.mu.
func (o *org) event(finding uuid.UUID, kind model.FindingEventKind, at time.Time) {
	o.events = append(o.events, model.FindingEvent{ID: uuid.New(), FindingID: finding, Kind: kind, CreatedAt: at})
}

func copySource(s *model.Source) model.Source {
	c := *s
	c.DefaultSecrecyYears, c.VerifiedAt = ptr(s.DefaultSecrecyYears), ptr(s.VerifiedAt)
	return c
}

func copyRun(r *model.ScanRun) model.ScanRun {
	c := *r
	c.StartedAt, c.FinishedAt, c.Counts = ptr(r.StartedAt), ptr(r.FinishedAt), slices.Clone(r.Counts)
	return c
}

// CreateSource implements store.Store.
func (s *Store) CreateSource(_ context.Context, orgID uuid.UUID, src model.Source, at time.Time) (model.Source, error) {
	if err := store.CheckSource(src, at); err != nil {
		return model.Source{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	for _, old := range o.srcs {
		if old.Kind == src.Kind && old.Ref == src.Ref {
			return model.Source{}, fmt.Errorf("source %s %s: %w", src.Kind, src.Ref, store.ErrConflict)
		}
	}
	src.ID, src.OrgID, src.CreatedAt = uuid.New(), orgID, at
	stored := copySource(&src)
	o.srcs[src.ID] = &stored
	o.srcOrder = append(o.srcOrder, src.ID)
	return copySource(&stored), nil
}

// Source implements store.Store.
func (s *Store) Source(_ context.Context, orgID, id uuid.UUID) (model.Source, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src, ok := s.org(orgID).srcs[id]
	if !ok {
		return model.Source{}, notFound("source", id)
	}
	return copySource(src), nil
}

// VerifySource implements store.Store.
func (s *Store) VerifySource(_ context.Context, orgID, id uuid.UUID, by string, at time.Time) (model.Source, error) {
	if at.IsZero() {
		return model.Source{}, fmt.Errorf("%w: verification time is zero", store.ErrInvalid)
	}
	if by != model.VerifiedByDNS && by != model.VerifiedByFile {
		return model.Source{}, fmt.Errorf("%w: verification method %q", store.ErrInvalid, by)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src, ok := s.org(orgID).srcs[id]
	if !ok {
		return model.Source{}, notFound("source", id)
	}
	if src.VerifiedAt == nil {
		src.VerifiedAt, src.VerifiedBy = &at, by
	}
	return copySource(src), nil
}

// SetSourceConfig implements store.Store.
func (s *Store) SetSourceConfig(_ context.Context, orgID, id uuid.UUID, sealed []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.srcs[id]; !ok {
		return notFound("source", id)
	}
	if sealed == nil {
		delete(o.srcConfig, id)
		return nil
	}
	o.srcConfig[id] = slices.Clone(sealed)
	return nil
}

// SourceConfig implements store.Store.
func (s *Store) SourceConfig(_ context.Context, orgID, id uuid.UUID) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.srcs[id]; !ok {
		return nil, notFound("source", id)
	}
	return slices.Clone(o.srcConfig[id]), nil
}

// Sources implements store.Store.
func (s *Store) Sources(_ context.Context, orgID uuid.UUID) ([]model.Source, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	var out []model.Source
	for _, id := range o.srcOrder {
		out = append(out, copySource(o.srcs[id]))
	}
	return out, nil
}

// CreateScanRun implements store.Store.
func (s *Store) CreateScanRun(_ context.Context, orgID, sourceID uuid.UUID, registryVersion, rulesVersion int, at time.Time) (model.ScanRun, error) {
	if err := store.CheckScanRun(registryVersion, rulesVersion, at); err != nil {
		return model.ScanRun{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.srcs[sourceID]; !ok {
		return model.ScanRun{}, notFound("source", sourceID)
	}
	r := model.ScanRun{
		ID: uuid.New(), OrgID: orgID, SourceID: sourceID, Status: model.ScanQueued, CreatedAt: at,
		RegistryVersion: registryVersion, RulesVersion: rulesVersion,
	}
	o.runs[r.ID] = &r
	o.runOrder = append(o.runOrder, r.ID)
	return copyRun(&r), nil
}

// StartScanRun implements store.Store.
func (s *Store) StartScanRun(_ context.Context, orgID, runID uuid.UUID, at time.Time) (model.ScanRun, error) {
	if at.IsZero() {
		return model.ScanRun{}, invalid("scan run has no start time")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.org(orgID).run(runID, false)
	if err != nil {
		return model.ScanRun{}, err
	}
	if r.Status != model.ScanQueued {
		return model.ScanRun{}, fmt.Errorf("scan run %s is %s, not queued: %w", runID, r.Status, store.ErrConflict)
	}
	r.Status, r.StartedAt = model.ScanRunning, &at
	return copyRun(r), nil
}

// FinishScanRun implements store.Store.
func (s *Store) FinishScanRun(_ context.Context, orgID, runID uuid.UUID, f store.FinishScan) (model.ScanRun, error) {
	if err := store.CheckFinishScan(f); err != nil {
		return model.ScanRun{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	r, err := o.run(runID, false)
	if err != nil {
		return model.ScanRun{}, err
	}
	if r.Status != model.ScanRunning {
		return model.ScanRun{}, fmt.Errorf("scan run %s is %s, not running: %w", runID, r.Status, store.ErrConflict)
	}
	r.Status, r.FinishedAt, r.Counts, r.Error = f.Status, &f.At, slices.Clone(f.Counts), f.Error
	if f.Status != model.ScanSucceeded {
		return copyRun(r), nil
	}
	for _, id := range o.findingOrder {
		finding := o.findings[id]
		last, ok := o.runs[finding.LastScanRunID]
		if finding.Status == model.FindingResolved || !ok || last.ID == r.ID || last.SourceID != r.SourceID ||
			last.StartedAt == nil || last.StartedAt.After(*r.StartedAt) {
			continue
		}
		finding.Status, finding.ResolvedAt, finding.AcceptedUntil = model.FindingResolved, &f.At, nil
		o.event(id, model.EventResolved, f.At)
	}
	return copyRun(r), nil
}

// ScanRun implements store.Store.
func (s *Store) ScanRun(_ context.Context, orgID, id uuid.UUID) (model.ScanRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.org(orgID).run(id, false)
	if err != nil {
		return model.ScanRun{}, err
	}
	return copyRun(r), nil
}

// ScanRuns implements store.Store.
func (s *Store) ScanRuns(_ context.Context, orgID, sourceID uuid.UUID) ([]model.ScanRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.srcs[sourceID]; !ok {
		return nil, notFound("source", sourceID)
	}
	var out []model.ScanRun
	for _, id := range o.runOrder {
		if r := o.runs[id]; r.SourceID == sourceID {
			out = append(out, copyRun(r))
		}
	}
	return out, nil
}

// UpsertOwner implements store.Store.
func (s *Store) UpsertOwner(_ context.Context, orgID uuid.UUID, name, email string) (model.Owner, error) {
	if err := store.CheckOwner(name); err != nil {
		return model.Owner{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if old, ok := o.owners[name]; ok {
		old.Email = email
		return *old, nil
	}
	w := model.Owner{ID: uuid.New(), OrgID: orgID, Name: name, Email: email}
	o.owners[name] = &w
	o.ownerOrder = append(o.ownerOrder, name)
	return w, nil
}

// Owners implements store.Store.
func (s *Store) Owners(_ context.Context, orgID uuid.UUID) ([]model.Owner, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	var out []model.Owner
	for _, name := range o.ownerOrder {
		out = append(out, *o.owners[name])
	}
	return out, nil
}

// AcceptFinding implements store.Store. The memory store keeps no users, so
// it cannot check a.Actor.
func (s *Store) AcceptFinding(_ context.Context, orgID, findingID uuid.UUID, a store.Acceptance) (model.Finding, error) {
	if err := store.CheckAcceptance(a); err != nil {
		return model.Finding{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	f, ok := o.findings[findingID]
	if !ok {
		return model.Finding{}, notFound("finding", findingID)
	}
	if f.Status != model.FindingOpen {
		return model.Finding{}, fmt.Errorf("finding %s is %s, not open: %w", findingID, f.Status, store.ErrConflict)
	}
	f.Status, f.AcceptedUntil = model.FindingAccepted, &a.ExpiresAt
	o.events = append(o.events, model.FindingEvent{
		ID: uuid.New(), FindingID: findingID, ActorUserID: ptr(a.Actor), Kind: model.EventAccepted,
		Note: a.Note, ExpiresAt: &a.ExpiresAt, CreatedAt: a.At,
	})
	return copyFinding(f), nil
}

// ExpireAcceptances implements store.Store.
func (s *Store) ExpireAcceptances(_ context.Context, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, o := range s.orgs {
		for _, id := range o.findingOrder {
			f := o.findings[id]
			if f.Status != model.FindingAccepted || f.AcceptedUntil == nil || f.AcceptedUntil.After(now) {
				continue
			}
			f.Status, f.AcceptedUntil = model.FindingOpen, nil
			o.event(id, model.EventAcceptanceExpired, now)
			n++
		}
	}
	return n, nil
}

// FindingEvents implements store.Store.
func (s *Store) FindingEvents(_ context.Context, orgID, findingID uuid.UUID) ([]model.FindingEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, ok := o.findings[findingID]; !ok {
		return nil, notFound("finding", findingID)
	}
	var out []model.FindingEvent
	for _, e := range o.events {
		if e.FindingID == findingID {
			e.ActorUserID, e.ExpiresAt = ptr(e.ActorUserID), ptr(e.ExpiresAt)
			out = append(out, e)
		}
	}
	return out, nil
}

// AddReadinessSnapshot implements store.Store.
func (s *Store) AddReadinessSnapshot(_ context.Context, orgID uuid.UUID, snap model.ReadinessSnapshot) (model.ReadinessSnapshot, error) {
	if err := store.CheckSnapshot(snap); err != nil {
		return model.ReadinessSnapshot{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.org(orgID)
	if _, err := o.run(snap.ScanRunID, false); err != nil {
		return model.ReadinessSnapshot{}, err
	}
	snap.ID, snap.OrgID, snap.Counts = uuid.New(), orgID, slices.Clone(snap.Counts)
	i := slices.IndexFunc(o.snapshots, func(x model.ReadinessSnapshot) bool {
		return x.ScanRunID == snap.ScanRunID && x.Scope == snap.Scope && x.ScopeRef == snap.ScopeRef
	})
	if i >= 0 {
		snap.ID = o.snapshots[i].ID
		o.snapshots[i] = snap
	} else {
		o.snapshots = append(o.snapshots, snap)
	}
	snap.Counts = slices.Clone(snap.Counts)
	return snap, nil
}

// ReadinessSnapshots implements store.Store.
func (s *Store) ReadinessSnapshots(_ context.Context, orgID uuid.UUID, scope, scopeRef string) ([]model.ReadinessSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []model.ReadinessSnapshot
	for _, snap := range s.org(orgID).snapshots {
		if snap.Scope == scope && snap.ScopeRef == scopeRef {
			snap.Counts = slices.Clone(snap.Counts)
			out = append(out, snap)
		}
	}
	return out, nil
}

// PruneObservations implements store.Store.
func (s *Store) PruneObservations(_ context.Context, before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	months := map[time.Time]bool{}
	for _, o := range s.orgs {
		o.observations = slices.DeleteFunc(o.observations, func(row observation) bool {
			end := store.MonthEnd(row.obs.ObservedAt)
			if end.After(before) {
				return false
			}
			months[end] = true
			return true
		})
	}
	return len(months), nil
}

// CountFinishedScans implements store.Store.
func (s *Store) CountFinishedScans(context.Context) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for _, o := range s.orgs {
		for _, r := range o.runs {
			if r.Status == model.ScanSucceeded || r.Status == model.ScanPartial {
				n++
			}
		}
	}
	return n, nil
}
