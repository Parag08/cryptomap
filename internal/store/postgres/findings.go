package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/postgres/sqlcgen"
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

// UpsertFinding implements store.Store. The finding, its crypto-use links
// and the opened/reopened event commit together.
func (s *Store) UpsertFinding(ctx context.Context, orgID uuid.UUID, f model.Finding, seenAt time.Time) (model.Finding, error) {
	if err := store.CheckFinding(f, seenAt); err != nil {
		return model.Finding{}, err
	}
	factors, err := json.Marshal(f.RiskFactors)
	if err != nil {
		return model.Finding{}, fmt.Errorf("%w: risk factors: %v", store.ErrInvalid, err)
	}
	uses := dedupe(f.CryptoUseIDs)
	op := "store finding " + f.RuleID
	var out model.Finding
	err = s.inTx(ctx, op, func(q *sqlcgen.Queries) error {
		if _, err := q.GetAsset(ctx, sqlcgen.GetAssetParams{OrgID: orgID, ID: f.AssetID}); err != nil {
			return wrap(err, op, "asset "+f.AssetID.String())
		}
		known, err := q.CryptoUsesByID(ctx, sqlcgen.CryptoUsesByIDParams{OrgID: orgID, Ids: uses})
		if err != nil {
			return wrap(err, op, "")
		}
		for _, id := range uses {
			i := slices.IndexFunc(known, func(u sqlcgen.CryptoUsesByIDRow) bool { return u.ID == id })
			if i < 0 {
				return fmt.Errorf("%s: crypto use %s: %w", op, id, store.ErrNotFound)
			}
			if known[i].AssetID != f.AssetID {
				return fmt.Errorf("%s: %w: crypto use %s belongs to another asset", op, store.ErrInvalid, id)
			}
		}

		missing := "scan run " + f.LastScanRunID.String()
		event := model.EventOpened
		row, err := q.InsertFinding(ctx, sqlcgen.InsertFindingParams{
			OrgID: orgID, AssetID: f.AssetID, RuleID: f.RuleID, Severity: string(f.Severity), RiskScore: f.RiskScore,
			RiskFactors: factors, Wave: string(f.Wave), Title: f.Title, Recommendation: f.Recommendation,
			SeenAt: seenAt, LastScanRunID: nilID(f.LastScanRunID),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			// It exists (or the run does not): lock it, then update it.
			var old sqlcgen.Finding
			old, err = q.LockFinding(ctx, sqlcgen.LockFindingParams{OrgID: orgID, AssetID: f.AssetID, RuleID: f.RuleID})
			if err != nil {
				return wrap(err, op, missing)
			}
			if old.ResolvedAt != nil && seenAt.Before(*old.ResolvedAt) {
				return s.staleReport(ctx, q, op, orgID, old, f.LastScanRunID, seenAt, &out)
			}
			event = ""
			if old.Status == string(model.FindingResolved) {
				event = model.EventReopened
			}
			row, err = q.UpdateFinding(ctx, sqlcgen.UpdateFindingParams{
				OrgID: orgID, ID: old.ID, Severity: string(f.Severity), RiskScore: f.RiskScore, RiskFactors: factors,
				Wave: string(f.Wave), Title: f.Title, Recommendation: f.Recommendation,
				SeenAt: seenAt, LastScanRunID: nilID(f.LastScanRunID),
			})
		}
		if err != nil {
			return wrap(err, op, missing)
		}
		if err := q.ClearFindingCryptoUses(ctx, sqlcgen.ClearFindingCryptoUsesParams{OrgID: orgID, FindingID: row.ID}); err != nil {
			return wrap(err, op, "")
		}
		if err := q.SetFindingCryptoUses(ctx, sqlcgen.SetFindingCryptoUsesParams{OrgID: orgID, FindingID: row.ID, CryptoUseIds: uses}); err != nil {
			return wrap(err, op, "")
		}
		if event != "" {
			err := q.AddFindingEvents(ctx, sqlcgen.AddFindingEventsParams{
				FindingIds: []uuid.UUID{row.ID}, Kind: string(event), CreatedAt: seenAt,
			})
			if err != nil {
				return wrap(err, op, "")
			}
		}
		out, err = toFinding(row, uses)
		return err
	})
	return out, err
}

// staleReport handles a report made before the finding was resolved: the
// finding stays resolved and keeps its run and links.
func (s *Store) staleReport(ctx context.Context, q *sqlcgen.Queries, op string, orgID uuid.UUID, old sqlcgen.Finding, run uuid.UUID, seenAt time.Time, out *model.Finding) error {
	if run != uuid.Nil {
		if _, err := q.GetScanRun(ctx, sqlcgen.GetScanRunParams{OrgID: orgID, ID: run}); err != nil {
			return wrap(err, op, "scan run "+run.String())
		}
	}
	row, err := q.WidenFindingFirstSeen(ctx, sqlcgen.WidenFindingFirstSeenParams{OrgID: orgID, ID: old.ID, SeenAt: seenAt})
	if err != nil {
		return wrap(err, op, "")
	}
	uses, err := q.FindingCryptoUseIDs(ctx, sqlcgen.FindingCryptoUseIDsParams{OrgID: orgID, FindingID: old.ID})
	if err != nil {
		return wrap(err, op, "")
	}
	*out, err = toFinding(row, uses)
	return err
}

// Findings implements store.Store.
func (s *Store) Findings(ctx context.Context, orgID uuid.UUID) ([]model.Finding, error) {
	rows, err := s.q.ListFindings(ctx, orgID)
	if err != nil {
		return nil, wrap(err, "list findings", "")
	}
	var out []model.Finding
	for _, r := range rows {
		f, err := toFinding(r.Finding, r.CryptoUseIds)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

// AcceptFinding implements store.Store.
func (s *Store) AcceptFinding(ctx context.Context, orgID, findingID uuid.UUID, a store.Acceptance) (model.Finding, error) {
	if err := store.CheckAcceptance(a); err != nil {
		return model.Finding{}, err
	}
	const op = "accept finding"
	var out model.Finding
	err := s.inTx(ctx, op, func(q *sqlcgen.Queries) error {
		old, err := q.LockFindingByID(ctx, sqlcgen.LockFindingByIDParams{OrgID: orgID, ID: findingID})
		if err != nil {
			return wrap(err, op, "finding "+findingID.String())
		}
		if old.Status != string(model.FindingOpen) {
			return fmt.Errorf("%s: finding %s is %s, not open: %w", op, findingID, old.Status, store.ErrConflict)
		}
		if a.Actor != nil {
			// The foreign key alone would accept another organization's user.
			if ok, err := q.UserInOrg(ctx, sqlcgen.UserInOrgParams{OrgID: orgID, ID: *a.Actor}); err != nil {
				return wrap(err, op, "")
			} else if !ok {
				return fmt.Errorf("%s: user %s: %w", op, *a.Actor, store.ErrNotFound)
			}
		}
		row, err := q.AcceptFinding(ctx, sqlcgen.AcceptFindingParams{OrgID: orgID, ID: findingID, AcceptedUntil: a.ExpiresAt})
		if err != nil {
			return wrap(err, op, "finding "+findingID.String())
		}
		err = q.AddFindingEvents(ctx, sqlcgen.AddFindingEventsParams{
			FindingIds: []uuid.UUID{findingID}, ActorUserID: a.Actor, Kind: string(model.EventAccepted),
			Note: a.Note, ExpiresAt: &a.ExpiresAt, CreatedAt: a.At,
		})
		if err != nil {
			return wrap(err, op, "")
		}
		uses, err := q.FindingCryptoUseIDs(ctx, sqlcgen.FindingCryptoUseIDsParams{OrgID: orgID, FindingID: findingID})
		if err != nil {
			return wrap(err, op, "")
		}
		out, err = toFinding(row, uses)
		return err
	})
	return out, err
}

// ExpireAcceptances implements store.Store.
func (s *Store) ExpireAcceptances(ctx context.Context, now time.Time) (int, error) {
	const op = "expire acceptances"
	n := 0
	err := s.inTx(ctx, op, func(q *sqlcgen.Queries) error {
		ids, err := q.ExpireAcceptances(ctx, now)
		if err != nil {
			return wrap(err, op, "")
		}
		n = len(ids)
		return wrap(q.AddFindingEvents(ctx, sqlcgen.AddFindingEventsParams{
			FindingIds: ids, Kind: string(model.EventAcceptanceExpired), CreatedAt: now,
		}), op, "")
	})
	return n, err
}

// FindingEvents implements store.Store.
func (s *Store) FindingEvents(ctx context.Context, orgID, findingID uuid.UUID) ([]model.FindingEvent, error) {
	rows, err := s.q.ListFindingEvents(ctx, sqlcgen.ListFindingEventsParams{OrgID: orgID, FindingID: findingID})
	if err != nil {
		return nil, wrap(err, "list finding events", "")
	}
	if len(rows) == 0 { // every finding has at least its "opened" event
		return nil, fmt.Errorf("finding %s: %w", findingID, store.ErrNotFound)
	}
	var out []model.FindingEvent
	for _, r := range rows {
		out = append(out, model.FindingEvent{
			ID: r.ID, FindingID: r.FindingID, ActorUserID: r.ActorUserID, Kind: model.FindingEventKind(r.Kind),
			Note: r.Note, ExpiresAt: utcPtr(r.ExpiresAt), CreatedAt: utc(r.CreatedAt),
		})
	}
	return out, nil
}

// AddReadinessSnapshot implements store.Store.
func (s *Store) AddReadinessSnapshot(ctx context.Context, orgID uuid.UUID, snap model.ReadinessSnapshot) (model.ReadinessSnapshot, error) {
	if err := store.CheckSnapshot(snap); err != nil {
		return model.ReadinessSnapshot{}, err
	}
	row, err := s.q.AddReadinessSnapshot(ctx, sqlcgen.AddReadinessSnapshotParams{
		OrgID: orgID, ScanRunID: snap.ScanRunID, Scope: snap.Scope, ScopeRef: snap.ScopeRef, Readiness: snap.Readiness,
		ReadinessAchievable: snap.Achievable, Counts: jsonOrNil(snap.Counts), CreatedAt: snap.CreatedAt,
	})
	if err != nil {
		return model.ReadinessSnapshot{}, wrap(err, "store readiness snapshot", "scan run "+snap.ScanRunID.String())
	}
	return toSnapshot(row), nil
}

func toSnapshot(r sqlcgen.ReadinessSnapshot) model.ReadinessSnapshot {
	return model.ReadinessSnapshot{
		ID: r.ID, OrgID: r.OrgID, ScanRunID: r.ScanRunID, Scope: r.Scope, ScopeRef: r.ScopeRef,
		Readiness: r.Readiness, Achievable: r.ReadinessAchievable, Counts: r.Counts, CreatedAt: utc(r.CreatedAt),
	}
}

// ReadinessSnapshots implements store.Store.
func (s *Store) ReadinessSnapshots(ctx context.Context, orgID uuid.UUID, scope, scopeRef string) ([]model.ReadinessSnapshot, error) {
	rows, err := s.q.ListReadinessSnapshots(ctx, sqlcgen.ListReadinessSnapshotsParams{OrgID: orgID, Scope: scope, ScopeRef: scopeRef})
	if err != nil {
		return nil, wrap(err, "list readiness snapshots", "")
	}
	var out []model.ReadinessSnapshot
	for _, r := range rows {
		out = append(out, toSnapshot(r))
	}
	return out, nil
}
