package service

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/memory"
)

type stubDNS struct {
	records []string
	err     error
	asked   []string
}

func (d *stubDNS) TXT(_ context.Context, name string) ([]string, error) {
	d.asked = append(d.asked, name)
	return d.records, d.err
}

type stubQueue struct{ queued []uuid.UUID }

func (q *stubQueue) EnqueueScan(_ context.Context, _, sourceID uuid.UUID, _ string) (model.ScanRun, error) {
	q.queued = append(q.queued, sourceID)
	return model.ScanRun{ID: uuid.New(), SourceID: sourceID, Status: model.ScanQueued}, nil
}

func TestNormalizeDomain(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":                            "example.com",
		" Example.COM. ":                         "example.com",
		"a-b.xn--bcher-kva.example":              "a-b.xn--bcher-kva.example",
		"":                                       "",
		"localhost":                              "",
		"exa mple.com":                           "",
		"https://example.com":                    "",
		"example.com/path":                       "",
		"example.com:443":                        "",
		"-a.example.com":                         "",
		"a..example.com":                         "",
		"bücher.example":                         "",
		"*.example.com":                          "",
		strings.Repeat("a", 64) + ".example.com": "",
		strings.Repeat("a.", 130) + "com":        "",
	} {
		got, err := normalizeDomain(in)
		if got != want || (want == "") != errors.Is(err, store.ErrInvalid) {
			t.Errorf("normalizeDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestSources(t *testing.T) {
	ctx := context.Background()
	org, other := uuid.New(), uuid.New()
	now := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	st := memory.New()
	dns, queue := &stubDNS{}, &stubQueue{}
	svc := NewSources(st, queue, dns, slog.New(slog.NewTextHandler(io.Discard, nil)), func() time.Time { return now })

	src, err := svc.CreateDomain(ctx, org, "Example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if src.Ref != "example.com" || src.DisplayName != "example.com" || len(src.VerifyToken) != 32 || src.VerifiedAt != nil || !src.CreatedAt.Equal(now) {
		t.Fatalf("new source: %+v", src)
	}
	if again, err := svc.CreateDomain(ctx, other, "example.com", ""); err != nil || again.VerifyToken == src.VerifyToken {
		t.Errorf("another organization adding the same domain: %+v, %v", again, err)
	}
	if _, err := svc.CreateDomain(ctx, org, "EXAMPLE.com.", "x"); !errors.Is(err, store.ErrConflict) {
		t.Errorf("duplicate domain: %v", err)
	}

	// Unverified: no scan, and the queue is never asked.
	if _, err := svc.StartScan(ctx, org, src.ID); !errors.Is(err, ErrNotVerified) || len(queue.queued) != 0 {
		t.Fatalf("scan of an unverified source: %v, queued %v", err, queue.queued)
	}

	for name, c := range map[string]struct {
		records []string
		err     error
		want    error
	}{
		"no records":           {nil, nil, ErrNotVerified},
		"another token":        {[]string{VerifyPrefix + "0000"}, nil, ErrNotVerified},
		"token as a substring": {[]string{"x" + VerifyRecord(src) + "y"}, nil, ErrNotVerified},
		"token without prefix": {[]string{src.VerifyToken}, nil, ErrNotVerified},
		"lookup fails":         {nil, errors.New("timeout"), ErrLookup},
	} {
		dns.records, dns.err = c.records, c.err
		if _, err := svc.Verify(ctx, org, src.ID); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if got, _ := svc.Get(ctx, org, src.ID); got.VerifiedAt != nil {
			t.Fatalf("%s verified the source", name)
		}
	}
	// Another organization that publishes this organization's record proves nothing for itself.
	dns.records, dns.err = []string{"unrelated", " " + VerifyRecord(src) + " "}, nil
	if _, err := svc.Verify(ctx, other, src.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("verify across organizations: %v", err)
	}
	dns.asked = nil
	got, err := svc.Verify(ctx, org, src.ID)
	if err != nil || got.VerifiedAt == nil || !got.VerifiedAt.Equal(now) || len(dns.asked) != 1 || dns.asked[0] != "example.com" {
		t.Fatalf("verify: %+v, %v, asked %v", got, err, dns.asked)
	}
	// Verified stays verified, without another lookup.
	dns.records = nil
	if got, err := svc.Verify(ctx, org, src.ID); err != nil || got.VerifiedAt == nil || len(dns.asked) != 1 {
		t.Errorf("second verify: %+v, %v, asked %v", got, err, dns.asked)
	}

	if run, err := svc.StartScan(ctx, org, src.ID); err != nil || run.SourceID != src.ID || len(queue.queued) != 1 {
		t.Errorf("scan: %+v, %v", run, err)
	}
	if _, err := svc.StartScan(ctx, other, src.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("scan across organizations: %v", err)
	}

	// Sources of other kinds are neither DNS-verified nor scanned here.
	verified := now
	aws, err := st.CreateSource(ctx, org, model.Source{Kind: "aws", Ref: "123456789012", VerifiedAt: &verified}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartScan(ctx, org, aws.ID); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("scan of an aws source: %v", err)
	}
	unverified, err := st.CreateSource(ctx, org, model.Source{Kind: "repo", Ref: "acme"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify(ctx, org, unverified.ID); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("verify of a repo source: %v", err)
	}
	if len(queue.queued) != 1 {
		t.Errorf("queued %d scans, want 1", len(queue.queued))
	}
}
