package store

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/model"
)

// The checks below are shared by every implementation, so the stores reject
// exactly the same rows. Each returns nil or an error wrapping ErrInvalid.

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func jsonOrEmpty(what string, raw json.RawMessage) error {
	if len(raw) > 0 && !json.Valid(raw) {
		return invalid("%s is not valid JSON", what)
	}
	return nil
}

// CheckSource validates a new source.
func CheckSource(s model.Source, at time.Time) error {
	switch {
	case s.Kind == "" || s.Ref == "":
		return invalid("source needs a kind and a ref")
	case s.DefaultSecrecyYears != nil && *s.DefaultSecrecyYears < 0:
		return invalid("default secrecy of %d years", *s.DefaultSecrecyYears)
	case at.IsZero():
		return invalid("source has no creation time")
	}
	return nil
}

// CheckScanRun validates a new scan run.
func CheckScanRun(registryVersion, rulesVersion int, at time.Time) error {
	switch {
	case registryVersion < 1 || rulesVersion < 1:
		return invalid("scan run needs the registry and rules versions, got %d and %d", registryVersion, rulesVersion)
	case at.IsZero():
		return invalid("scan run has no creation time")
	}
	return nil
}

// CheckFinishScan validates how a run ended.
func CheckFinishScan(f FinishScan) error {
	switch {
	case !f.Status.Finished():
		return invalid("a scan run cannot finish as %q", f.Status)
	case f.At.IsZero():
		return invalid("scan run has no finish time")
	}
	return jsonOrEmpty("scan run counts", f.Counts)
}

// CheckOwner validates an owner.
func CheckOwner(name string) error {
	if name == "" {
		return invalid("owner has no name")
	}
	return nil
}

// CheckAsset validates an asset upsert.
func CheckAsset(a model.Asset, seenAt time.Time) error {
	switch {
	case !a.Type.Valid():
		return invalid("asset type %q", a.Type)
	case a.Natural == "":
		return invalid("asset has no natural key")
	case a.SecrecyYears != nil && *a.SecrecyYears < 0:
		return invalid("secrecy of %d years", *a.SecrecyYears)
	case seenAt.IsZero():
		return invalid("asset has no seen-at time")
	}
	return nil
}

// CheckAssetSource validates an asset-source record.
func CheckAssetSource(sourceID, scanRunID uuid.UUID) error {
	if sourceID == uuid.Nil || scanRunID == uuid.Nil {
		return invalid("asset source needs a source and a scan run")
	}
	return nil
}

// CheckLink validates an asset link.
func CheckLink(from, to uuid.UUID, relation string, seenAt time.Time) error {
	switch {
	case relation == "":
		return invalid("link has no relation")
	case from == to:
		return invalid("asset %s linked to itself", from)
	case seenAt.IsZero():
		return invalid("link has no seen-at time")
	}
	return nil
}

// CheckCryptoUse validates a crypto use upsert.
func CheckCryptoUse(u model.CryptoUse, seenAt time.Time) error {
	switch {
	case u.Algorithm == "":
		return invalid("crypto use has no algorithm")
	case u.Purpose == "" || u.Status == "" || u.Context == "":
		return invalid("crypto use needs a purpose, a status and a context")
	case !(u.Confidence >= 0 && u.Confidence <= 1): // also rejects NaN
		return invalid("confidence %v is outside 0..1", u.Confidence)
	case seenAt.IsZero():
		return invalid("crypto use has no seen-at time")
	}
	return nil
}

// CheckObservation validates a new observation.
func CheckObservation(scanRunID uuid.UUID, o model.Observation) error {
	switch {
	case scanRunID == uuid.Nil:
		return invalid("observation has no scan run")
	case o.Source == "" || o.Kind == "":
		return invalid("observation needs a source and a kind")
	case o.PayloadVersion < 1:
		return invalid("observation payload version %d", o.PayloadVersion)
	case o.ObservedAt.IsZero():
		return invalid("observation has no observed-at time")
	}
	return jsonOrEmpty("observation payload", o.Payload)
}

// CheckEvidence validates evidence.
func CheckEvidence(e model.Evidence) error {
	switch {
	case e.Source == "":
		return invalid("evidence has no source")
	case e.ObservedAt.IsZero():
		return invalid("evidence has no observed-at time")
	}
	return jsonOrEmpty("evidence excerpt", e.Excerpt)
}

// CheckFinding validates a finding upsert.
func CheckFinding(f model.Finding, seenAt time.Time) error {
	switch {
	case f.RuleID == "":
		return invalid("finding has no rule")
	case f.Severity == "" || f.Wave == "":
		return invalid("finding needs a severity and a wave")
	case !(f.RiskScore >= 0 && f.RiskScore <= 100):
		return invalid("risk score %v is outside 0..100", f.RiskScore)
	case seenAt.IsZero():
		return invalid("finding has no seen-at time")
	}
	return nil
}

// CheckAcceptance validates an acceptance: it needs a reason and an end.
func CheckAcceptance(a Acceptance) error {
	switch {
	case a.Note == "":
		return invalid("accepting a finding needs a note")
	case a.At.IsZero():
		return invalid("acceptance has no time")
	case !a.ExpiresAt.After(a.At):
		return invalid("acceptance must expire after it is made")
	}
	return nil
}

// CheckSnapshot validates a readiness snapshot.
func CheckSnapshot(s model.ReadinessSnapshot) error {
	switch {
	case s.ScanRunID == uuid.Nil:
		return invalid("snapshot has no scan run")
	case s.Scope != model.ScopeOrg && s.Scope != model.ScopeSource && s.Scope != model.ScopeSurface:
		return invalid("snapshot scope %q", s.Scope)
	case (s.Scope == model.ScopeOrg) != (s.ScopeRef == ""):
		return invalid("snapshot scope %q with ref %q", s.Scope, s.ScopeRef)
	case !(s.Readiness >= 0 && s.Readiness <= 100) || !(s.Achievable >= 0 && s.Achievable <= 100):
		return invalid("snapshot scores %v and %v are outside 0..100", s.Readiness, s.Achievable)
	case s.CreatedAt.IsZero():
		return invalid("snapshot has no time")
	}
	return jsonOrEmpty("snapshot counts", s.Counts)
}

// MonthEnd returns the start of the calendar month (UTC) after t: the moment
// the month of observations holding t ends.
func MonthEnd(t time.Time) time.Time {
	y, m, _ := t.UTC().Date()
	return time.Date(y, m+1, 1, 0, 0, 0, 0, time.UTC)
}
