package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
)

// ErrNotVerified means ownership of a source is not proven, so it cannot be
// scanned (AGENTS.md: active scans only with ownership proof).
var ErrNotVerified = errors.New("ownership is not verified")

// ErrLookup means a DNS lookup needed to verify a source failed; the caller
// can try again.
var ErrLookup = errors.New("DNS lookup failed")

// KindDomain is the source kind of a DNS domain.
const KindDomain = "domain"

// VerifyPrefix starts the DNS TXT record, and the file, that prove ownership
// of a domain.
const VerifyPrefix = "cryptomap-verify="

// VerifyFilePath is where a host serves the file that proves its ownership,
// for an owner who cannot publish DNS records on the name (a host name lent
// by a hosting provider, such as one under vercel.app).
const VerifyFilePath = "/.well-known/cryptomap-verify.txt"

// SourceStore is the persistence Sources needs.
type SourceStore interface {
	CreateSource(ctx context.Context, orgID uuid.UUID, s model.Source, at time.Time) (model.Source, error)
	VerifySource(ctx context.Context, orgID, id uuid.UUID, by string, at time.Time) (model.Source, error)
	Source(ctx context.Context, orgID, id uuid.UUID) (model.Source, error)
	Sources(ctx context.Context, orgID uuid.UUID) ([]model.Source, error)
	ScanRun(ctx context.Context, orgID, id uuid.UUID) (model.ScanRun, error)
	ScanRuns(ctx context.Context, orgID, sourceID uuid.UUID) ([]model.ScanRun, error)
}

// ScanQueue queues scans (jobs.Queue).
type ScanQueue interface {
	// EnqueueScan queues a scan of a source of the given kind (KindDomain,
	// KindAWS or KindRepo).
	EnqueueScan(ctx context.Context, orgID, sourceID uuid.UUID, kind string) (model.ScanRun, error)
}

// TXTResolver looks up DNS TXT records.
type TXTResolver interface {
	TXT(ctx context.Context, name string) ([]string, error)
}

// FileFetcher reads the ownership file of a host: the body served at
// VerifyFilePath over HTTPS. It must not follow redirects or connect to a
// private address, since the host name comes from a user.
type FileFetcher interface {
	OwnershipFile(ctx context.Context, host string) (string, error)
}

// Sources is the use case behind the Sources page and API: what to scan,
// proof that the organization owns it, and starting scans.
type Sources struct {
	store SourceStore
	queue ScanQueue
	dns   TXTResolver
	// files is nil on a server that accepts the TXT record only.
	files FileFetcher
	log   *slog.Logger
	now   func() time.Time
	// connectors is nil on a server without AWS and GitHub sources.
	connectors *Connectors
}

// NewSources returns the use case.
func NewSources(st SourceStore, queue ScanQueue, dns TXTResolver, log *slog.Logger, now func() time.Time) *Sources {
	return &Sources{store: st, queue: queue, dns: dns, log: log, now: now}
}

// WithFileCheck lets a domain be verified by the file its host serves as well
// as by its TXT record. It returns s.
func (s *Sources) WithFileCheck(f FileFetcher) *Sources {
	s.files = f
	return s
}

// FileCheck reports whether a domain can be verified by a file.
func (s *Sources) FileCheck() bool { return s.files != nil }

// VerifyFileURL is where the host of a domain source must serve VerifyRecord
// to be verified by file.
func VerifyFileURL(s model.Source) string { return "https://" + s.Ref + VerifyFilePath }

// VerifyRecord is the TXT record the owner of a domain source must publish
// on the domain itself, or the content of the file its host must serve.
func VerifyRecord(s model.Source) string { return VerifyPrefix + s.VerifyToken }

// normalizeDomain lower-cases a domain name and checks it is one.
func normalizeDomain(name string) (string, error) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if d == "" || len(d) > 253 || !strings.Contains(d, ".") {
		return "", fmt.Errorf("%w: %q is not a domain name", store.ErrInvalid, name)
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: %q is not a domain name", store.ErrInvalid, name)
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", fmt.Errorf("%w: %q is not a domain name (write international names in their xn-- form)", store.ErrInvalid, name)
			}
		}
	}
	return d, nil
}

// newVerifyToken returns a random token for a source's TXT record.
func newVerifyToken() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("make a verification token: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

// CreateDomain adds a domain to scan. It is not verified yet: the answer
// carries the token for the TXT record. A domain the organization already
// has is store.ErrConflict.
func (s *Sources) CreateDomain(ctx context.Context, orgID uuid.UUID, domain, displayName string) (model.Source, error) {
	ref, err := normalizeDomain(domain)
	if err != nil {
		return model.Source{}, err
	}
	token, err := newVerifyToken()
	if err != nil {
		return model.Source{}, err
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = ref
	}
	src, err := s.store.CreateSource(ctx, orgID, model.Source{
		Kind: KindDomain, Ref: ref, DisplayName: displayName, VerifyToken: token,
	}, s.now())
	if err != nil {
		return model.Source{}, fmt.Errorf("add domain %s: %w", ref, err)
	}
	s.log.InfoContext(ctx, "source added", "org", orgID, "source", src.ID, "kind", src.Kind, "ref", src.Ref)
	return src, nil
}

// List returns the organization's sources, oldest first.
func (s *Sources) List(ctx context.Context, orgID uuid.UUID) ([]model.Source, error) {
	return s.store.Sources(ctx, orgID)
}

// Get returns one source.
func (s *Sources) Get(ctx context.Context, orgID, id uuid.UUID) (model.Source, error) {
	return s.store.Source(ctx, orgID, id)
}

// Verify proves ownership of a domain and marks the source verified. The
// TXT record on the domain is looked for first: it proves the whole domain.
// Without it, the file the host serves at VerifyFilePath proves that one
// host, so its scans do not look for subdomains. Neither found is
// ErrNotVerified, as is a source that has no token.
func (s *Sources) Verify(ctx context.Context, orgID, id uuid.UUID) (model.Source, error) {
	src, err := s.store.Source(ctx, orgID, id)
	if err != nil {
		return model.Source{}, err
	}
	if src.VerifiedAt != nil {
		return src, nil
	}
	if src.Kind != KindDomain {
		return model.Source{}, fmt.Errorf("%w: a %s source is not verified through DNS", store.ErrInvalid, src.Kind)
	}
	if src.VerifyToken == "" {
		return model.Source{}, fmt.Errorf("%w: %s has no verification token; add the domain again", ErrNotVerified, src.Ref)
	}
	want := VerifyRecord(src)
	by, err := s.proof(ctx, src, want)
	if err != nil {
		return model.Source{}, err
	}
	src, err = s.store.VerifySource(ctx, orgID, id, by, s.now())
	if err != nil {
		return model.Source{}, err
	}
	s.log.InfoContext(ctx, "source verified", "org", orgID, "source", src.ID, "ref", src.Ref, "by", by)
	return src, nil
}

// proof looks for want in the domain's TXT records, then in the file its
// host serves, and returns how ownership was proven.
func (s *Sources) proof(ctx context.Context, src model.Source, want string) (string, error) {
	records, dnsErr := s.dns.TXT(ctx, src.Ref)
	if dnsErr == nil && slices.ContainsFunc(records, func(r string) bool { return strings.TrimSpace(r) == want }) {
		return model.VerifiedByDNS, nil
	}
	if s.files == nil {
		if dnsErr != nil {
			return "", fmt.Errorf("%w: TXT records of %s: %w", ErrLookup, src.Ref, dnsErr)
		}
		return "", fmt.Errorf("%w: no TXT record %q on %s (a new record can take a few minutes to appear)",
			ErrNotVerified, want, src.Ref)
	}
	body, fileErr := s.files.OwnershipFile(ctx, src.Ref)
	switch {
	case fileErr == nil && strings.TrimSpace(body) == want:
		return model.VerifiedByFile, nil
	case dnsErr != nil:
		// The record may be there: the owner can try again.
		return "", fmt.Errorf("%w: TXT records of %s: %w", ErrLookup, src.Ref, dnsErr)
	case fileErr != nil:
		// The reason can name the address the server's resolver returned,
		// which is not the user's to see: it is logged, not shown.
		s.log.InfoContext(ctx, "ownership file not read", "org", src.OrgID, "source", src.ID, "ref", src.Ref, "error", fileErr)
		return "", fmt.Errorf("%w: no TXT record %q on %s (a new record can take a few minutes to appear), and no file at %s",
			ErrNotVerified, want, src.Ref, VerifyFileURL(src))
	}
	return "", fmt.Errorf("%w: no TXT record %q on %s (a new record can take a few minutes to appear), and the file at %s holds something else",
		ErrNotVerified, want, src.Ref, VerifyFileURL(src))
}

// StartScan queues a scan of a source. An unverified domain is
// ErrNotVerified: nothing is queued and nothing is probed. An AWS account or
// a repository needs no DNS record: the scan reads it with the access its
// owner gave, and fails if that access does not work.
func (s *Sources) StartScan(ctx context.Context, orgID, id uuid.UUID) (model.ScanRun, error) {
	src, err := s.store.Source(ctx, orgID, id)
	if err != nil {
		return model.ScanRun{}, err
	}
	switch src.Kind {
	case KindDomain:
		if src.VerifiedAt == nil {
			return model.ScanRun{}, fmt.Errorf("%w: prove ownership of %s first by publishing its TXT record or its file, then verify the source",
				ErrNotVerified, src.Ref)
		}
	case KindAWS, KindRepo:
		if s.connectors == nil {
			return model.ScanRun{}, fmt.Errorf("%w: %w", store.ErrInvalid, errNoConnectors)
		}
		// Checked before queueing, so a source that cannot be scanned (an
		// account added from the command line, without a role) says so now.
		if _, err := s.connectors.Target(ctx, src); err != nil {
			if errors.Is(err, ErrNoCredentials) {
				return model.ScanRun{}, fmt.Errorf("%w: %w", store.ErrInvalid, err)
			}
			return model.ScanRun{}, err
		}
	default:
		return model.ScanRun{}, fmt.Errorf("%w: scanning a %s source is not supported", store.ErrInvalid, src.Kind)
	}
	return s.queue.EnqueueScan(ctx, orgID, id, src.Kind)
}

// Scan returns one scan run.
func (s *Sources) Scan(ctx context.Context, orgID, runID uuid.UUID) (model.ScanRun, error) {
	return s.store.ScanRun(ctx, orgID, runID)
}

// Scans lists the runs of a source, newest first.
func (s *Sources) Scans(ctx context.Context, orgID, sourceID uuid.UUID) ([]model.ScanRun, error) {
	runs, err := s.store.ScanRuns(ctx, orgID, sourceID)
	if err != nil {
		return nil, err
	}
	slices.Reverse(runs)
	return runs, nil
}

// LastScan returns the organization's most recently created scan run, or
// false when nothing has been scanned yet.
func (s *Sources) LastScan(ctx context.Context, orgID uuid.UUID) (model.ScanRun, bool, error) {
	sources, err := s.store.Sources(ctx, orgID)
	if err != nil {
		return model.ScanRun{}, false, err
	}
	var (
		last  model.ScanRun
		found bool
	)
	for _, src := range sources {
		runs, err := s.store.ScanRuns(ctx, orgID, src.ID)
		if err != nil {
			return model.ScanRun{}, false, err
		}
		for _, r := range runs {
			if !found || r.CreatedAt.After(last.CreatedAt) {
				last, found = r, true
			}
		}
	}
	return last, found, nil
}
