package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/core/findings"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/memory"
)

// countingBuilder records what it is asked to score.
type countingBuilder struct{ got []model.Observation }

func (b *countingBuilder) Build(obs []model.Observation, _ findings.Options) (inventory.Inventory, []error) {
	b.got = obs
	return inventory.Inventory{}, nil
}

func TestPushes(t *testing.T) {
	ctx := context.Background()
	org, other := uuid.New(), uuid.New()
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := func() time.Time { return now }

	setup := func() (*Pushes, *brokenStore, *countingBuilder) {
		st := &brokenStore{Store: memory.New()}
		b := &countingBuilder{}
		runs := NewScanRuns(st, quiet, RunsConfig{RegistryVersion: 3, RulesVersion: 4, MaxStoredErrors: 2}, clock)
		return NewPushes(runs, NewScan(nil, b, quiet, ScanConfig{CertExpiryWarnDays: 30, DefaultSecrecyYears: 10}, clock)), st, b
	}
	scanned := ScanResult{
		Target:    collector.Target{Kind: collector.TargetDomain, Ref: "example.com"},
		StartedAt: now.Add(-time.Minute), Collectors: []string{"external.tls"},
		Observations: []model.Observation{{
			Source: "external.tls", Kind: model.ObsTLSHandshake, PayloadVersion: 1, ObservedAt: now,
			Subject: model.SubjectRef{Host: "example.com", Port: 443}, Payload: json.RawMessage(`{"version":"TLS 1.3"}`),
		}},
	}

	t.Run("a pushed scan survives the wire and is stored as a run of its source", func(t *testing.T) {
		p, st, b := setup()
		raw, err := json.Marshal(NewPush(scanned))
		if err != nil {
			t.Fatal(err)
		}
		var in Push
		if err := json.Unmarshal(raw, &in); err != nil {
			t.Fatal(err)
		}
		run, err := p.Store(ctx, org, in)
		if err != nil {
			t.Fatal(err)
		}
		if run.Status != model.ScanSucceeded || run.OrgID != org || run.RegistryVersion != 3 {
			t.Errorf("run: %+v", run)
		}
		if len(b.got) != 1 || b.got[0].Source != "external.tls" || b.got[0].Subject.Port != 443 || string(b.got[0].Payload) != `{"version":"TLS 1.3"}` {
			t.Errorf("scored: %+v", b.got)
		}
		srcs, _ := st.Sources(ctx, org)
		if len(srcs) != 1 || srcs[0].Kind != KindDomain || srcs[0].Ref != "example.com" || srcs[0].VerifiedAt != nil || srcs[0].ID != run.SourceID {
			t.Errorf("sources: %+v", srcs)
		}
		// A second push is a second run of the same source, and nothing
		// reaches another organization.
		again, err := p.Store(ctx, org, in)
		if err != nil || again.ID == run.ID || again.SourceID != run.SourceID {
			t.Errorf("second push: %+v, %v", again, err)
		}
		if srcs, _ := st.Sources(ctx, other); len(srcs) != 0 {
			t.Errorf("another organization got sources: %+v", srcs)
		}
		if _, err := st.ScanRun(ctx, other, run.ID); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("the run from another organization: %v", err)
		}
	})

	t.Run("limited and with errors is partial; nothing reached is failed", func(t *testing.T) {
		p, _, _ := setup()
		in := NewPush(scanned)
		in.Limited = true
		if run, err := p.Store(ctx, org, in); err != nil || run.Status != model.ScanPartial {
			t.Errorf("limited: %+v, %v", run, err)
		}
		in = NewPush(scanned)
		in.Errors = []PushError{{Source: "external.tls", At: now, Message: "connection refused"}}
		if run, err := p.Store(ctx, org, in); err != nil || run.Status != model.ScanPartial {
			t.Errorf("with errors: %+v, %v", run, err)
		}
		in.Observations = nil
		run, err := p.Store(ctx, org, in)
		if err != nil || run.Status != model.ScanFailed || !strings.Contains(run.Error, "connection refused") {
			t.Errorf("nothing reached: %+v, %v", run, err)
		}
	})

	t.Run("invalid pushes are refused and store nothing", func(t *testing.T) {
		p, st, _ := setup()
		good := NewPush(scanned)
		cases := map[string]func(*Push){
			"unknown kind":          func(p *Push) { p.Kind = "all" },
			"no kind":               func(p *Push) { p.Kind = "" },
			"no ref":                func(p *Push) { p.Ref = "" },
			"padded ref":            func(p *Push) { p.Ref = " example.com" },
			"long ref":              func(p *Push) { p.Ref = strings.Repeat("a", 2049) },
			"ref with a line break": func(p *Push) { p.Ref = "a\nb" },
			"no start":              func(p *Push) { p.StartedAt = time.Time{} },
			"observation, no source": func(p *Push) {
				p.Observations = []PushObservation{{Kind: "tls", ObservedAt: now, Payload: json.RawMessage(`{}`)}}
			},
			"observation, no kind": func(p *Push) {
				p.Observations = []PushObservation{{Source: "x", ObservedAt: now, Payload: json.RawMessage(`{}`)}}
			},
			"observation, no time": func(p *Push) {
				p.Observations = []PushObservation{{Source: "x", Kind: "tls", Payload: json.RawMessage(`{}`)}}
			},
			"observation, no payload": func(p *Push) { p.Observations = []PushObservation{{Source: "x", Kind: "tls", ObservedAt: now}} },
			"error without a message": func(p *Push) { p.Errors = []PushError{{Source: "x"}} },
		}
		for name, breakIt := range cases {
			in := good
			breakIt(&in)
			if _, err := p.Store(ctx, org, in); !errors.Is(err, store.ErrInvalid) {
				t.Errorf("%s: got %v, want invalid", name, err)
			}
		}
		if srcs, _ := st.Sources(ctx, org); len(srcs) != 0 {
			t.Errorf("a refused push made a source: %+v", srcs)
		}
	})

	t.Run("a push that cannot be stored does not leave its run running", func(t *testing.T) {
		p, st, _ := setup()
		st.broken = true
		if _, err := p.Store(ctx, org, NewPush(scanned)); err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Fatalf("got %v", err)
		}
		srcs, _ := st.Sources(ctx, org)
		runs, _ := st.ScanRuns(ctx, org, srcs[0].ID)
		if len(runs) != 1 || runs[0].Status != model.ScanFailed {
			t.Errorf("runs: %+v", runs)
		}
	})
}
