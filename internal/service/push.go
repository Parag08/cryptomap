package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
)

// Push is a scan that ran somewhere else (`cryptomap scan ... --push`), sent
// to a server to be stored. It carries what the collectors observed, never
// what the sender made of it: the server classifies and scores, as it does
// for its own scans.
type Push struct {
	// Kind and Ref name the source: domain, aws or repo, and its reference.
	Kind string `json:"kind"`
	Ref  string `json:"ref"`
	// Limited marks a scan of part of the source; it is stored as partial.
	Limited   bool      `json:"limited,omitempty"`
	StartedAt time.Time `json:"started_at"`
	// Probed counts the observations that collectors made, as opposed to
	// discovery: a scan that only discovered names reached nothing.
	// It is a pointer so that a push without it is refused, not read as 0.
	Probed       *int              `json:"probed"`
	Collectors   []string          `json:"collectors,omitempty"`
	Observations []PushObservation `json:"observations"`
	Errors       []PushError       `json:"errors,omitempty"`
}

// PushObservation is a model.Observation on the wire.
type PushObservation struct {
	Source         string           `json:"source"`
	ObservedAt     time.Time        `json:"observed_at"`
	Subject        model.SubjectRef `json:"subject"`
	Kind           model.ObsKind    `json:"kind"`
	PayloadVersion int              `json:"payload_version"`
	Payload        json.RawMessage  `json:"payload"`
}

// PushError is a model.ScanError on the wire.
type PushError struct {
	Source  string           `json:"source"`
	Subject model.SubjectRef `json:"subject"`
	At      time.Time        `json:"at"`
	Message string           `json:"message"`
}

// NewPush is the scan result as it is sent to a server.
func NewPush(res ScanResult) Push {
	p := Push{
		Kind: SourceKind(res.Target.Kind), Ref: res.Target.Ref, Limited: res.Limited, StartedAt: res.StartedAt, Probed: &res.probed,
		Collectors: res.Collectors, Observations: make([]PushObservation, len(res.Observations)),
	}
	for i, o := range res.Observations {
		p.Observations[i] = PushObservation{
			Source: o.Source, ObservedAt: o.ObservedAt, Subject: o.Subject, Kind: o.Kind, PayloadVersion: o.PayloadVersion, Payload: o.Payload,
		}
	}
	for _, e := range res.Errors {
		p.Errors = append(p.Errors, PushError{Source: e.Source, Subject: e.Subject, At: e.At, Message: e.Message})
	}
	return p
}

const maxPushRefLen = 2048

// ErrStalePush means the pushed scan started before a scan of the same source
// that is already stored. Storing it would close findings the newer scan
// reported. It wraps store.ErrConflict.
var ErrStalePush = fmt.Errorf("%w: a newer scan of this source is already stored", store.ErrConflict)

// result checks the push and turns it back into an unscored scan result. No
// time in it is later than now: the sender's clock does not decide which
// month an observation is kept under.
func (p Push) result(now time.Time) (ScanResult, error) {
	past := func(t time.Time) time.Time {
		if t.After(now) {
			return now
		}
		return t
	}
	invalid := func(format string, a ...any) (ScanResult, error) {
		return ScanResult{}, fmt.Errorf("%w: %s", store.ErrInvalid, fmt.Sprintf(format, a...))
	}
	var kind collector.TargetKind
	for _, k := range []collector.TargetKind{collector.TargetDomain, collector.TargetAWSAccount, collector.TargetRepo} {
		if SourceKind(k) == p.Kind {
			kind = k
		}
	}
	switch {
	case kind == "":
		return invalid("kind must be %s, %s or %s", KindDomain, KindAWS, KindRepo)
	case p.Ref == "" || p.Ref != strings.TrimSpace(p.Ref) || len(p.Ref) > maxPushRefLen || strings.ContainsAny(p.Ref, "\r\n\t"):
		return invalid("ref must name the source in 1 to %d characters", maxPushRefLen)
	case p.StartedAt.IsZero():
		return invalid("started_at is missing")
	case p.Observations == nil:
		// An answer cut short must not pass for a scan that saw nothing.
		return invalid("observations is missing; send [] for a scan that observed nothing")
	case p.Probed == nil || *p.Probed < 0 || *p.Probed > len(p.Observations):
		return invalid("probed must be a number between 0 and the number of observations")
	}
	res := ScanResult{
		Target:    collector.Target{Kind: kind, Ref: p.Ref, OwnershipProven: true},
		StartedAt: past(p.StartedAt), Collectors: p.Collectors, Limited: p.Limited,
		Observations: make([]model.Observation, len(p.Observations)),
	}
	for i, o := range p.Observations {
		switch {
		case o.Source == "" || o.Kind == "":
			return invalid("observation %d has no source or kind", i)
		case o.ObservedAt.IsZero():
			return invalid("observation %d has no observed_at", i)
		case !json.Valid(o.Payload):
			return invalid("observation %d has no JSON payload", i)
		}
		res.Observations[i] = model.Observation{
			Source: o.Source, ObservedAt: past(o.ObservedAt), Subject: o.Subject, Kind: o.Kind, PayloadVersion: o.PayloadVersion, Payload: o.Payload,
		}
	}
	for i, e := range p.Errors {
		if e.Message == "" {
			return invalid("error %d has no message", i)
		}
		res.Errors = append(res.Errors, model.ScanError{Source: e.Source, Subject: e.Subject, At: past(e.At), Message: e.Message})
	}
	res.probed = *p.Probed
	return res, nil
}

// Pushes stores scans that ran somewhere else.
type Pushes struct {
	runs *ScanRuns
	scan *Scan
}

// NewPushes returns the use case. scan scores the pushed observations; it
// needs no collectors.
func NewPushes(runs *ScanRuns, scan *Scan) *Pushes {
	return &Pushes{runs: runs, scan: scan}
}

// Store scores the pushed observations with this server's rules and stores
// them as a scan run of the organization's source (kind, ref), which is
// created when it is new. A new domain source is not verified, so the
// server itself will not scan it.
//
// A push that reached nothing is stored as a failed run and returned without
// an error. Invalid input wraps store.ErrInvalid; a scan older than one
// already stored for the source is ErrStalePush.
func (p *Pushes) Store(ctx context.Context, orgID uuid.UUID, in Push) (model.ScanRun, error) {
	res, err := in.result(p.runs.now())
	if err != nil {
		return model.ScanRun{}, err
	}
	src, err := p.runs.EnsureSource(ctx, orgID, in.Kind, in.Ref)
	if err != nil {
		return model.ScanRun{}, err
	}
	// Runs are ordered by when the server started them, and a run closes the
	// findings that earlier runs of its source reported and it did not. A
	// scan that arrives late must not do that to a newer one.
	earlier, err := p.runs.store.ScanRuns(ctx, orgID, src.ID)
	if err != nil {
		return model.ScanRun{}, fmt.Errorf("list the source's scan runs: %w", err)
	}
	for _, r := range earlier {
		if r.StartedAt != nil && r.StartedAt.After(res.StartedAt) {
			return model.ScanRun{}, ErrStalePush
		}
	}
	run, err := p.runs.Create(ctx, orgID, src.ID)
	if err != nil {
		return model.ScanRun{}, err
	}
	done, err := p.runs.Execute(ctx, orgID, run.ID, func(ctx context.Context, _ model.Source, ov ScanOverrides) (ScanResult, error) {
		p.scan.build(ctx, &res, ov)
		return res, nil
	})
	switch {
	case err == nil, errors.Is(err, ErrScanFailed):
		return done, nil
	}
	// Do not leave the run running: no worker will pick it up.
	if abandonErr := p.runs.Abandon(context.WithoutCancel(ctx), orgID, run.ID, err.Error()); abandonErr != nil {
		err = errors.Join(err, abandonErr)
	}
	return model.ScanRun{}, err
}
