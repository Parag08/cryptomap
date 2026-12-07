package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/secrets"
	"github.com/Parag08/cryptomap/internal/store"
)

// Source kinds beside KindDomain.
const (
	// KindAWS is an AWS account; its ref is the 12-digit account id.
	KindAWS = "aws"
	// KindRepo is source code; its ref is "<github host>/org" or
	// "<github host>/org/repo" on the server, and may be a local directory
	// for a scan stored from the command line.
	KindRepo = "repo"
)

// Target params the connectors set. The names are those the AWS and code
// collectors read (internal/collector/aws, internal/collector/code); a test
// keeps them equal.
const (
	paramRoleARN    = "role_arn"
	paramExternalID = "external_id"
	paramToken      = "token"
)

// SourceKind is the kind a target of kind k is stored under, "" when it is
// not stored.
func SourceKind(k collector.TargetKind) string {
	switch k {
	case collector.TargetDomain:
		return KindDomain
	case collector.TargetAWSAccount:
		return KindAWS
	case collector.TargetRepo:
		return KindRepo
	}
	return ""
}

var (
	awsAccountID = regexp.MustCompile(`^[0-9]{12}$`)
	// The partition is part of the ARN; the account must be the source's.
	awsRoleARN = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):iam::([0-9]{12}):role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	// The characters and length sts:AssumeRole accepts for an external id.
	awsExternalID = regexp.MustCompile(`^[A-Za-z0-9+=,.@:/-]{2,}$`)
	githubPart    = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

// maxExternalID is the longest external id sts:AssumeRole accepts.
const maxExternalID = 1224

// awsAccess is what is stored, encrypted, for an AWS source.
type awsAccess struct {
	RoleARN    string `json:"role_arn"`
	ExternalID string `json:"external_id"`
}

// repoAccess is what is stored, encrypted, for a repo source that needs a token.
type repoAccess struct {
	Token string `json:"token"`
}

// SourceCredentials reads and writes the credentials of a source (Credentials).
type SourceCredentials interface {
	Set(ctx context.Context, orgID, sourceID uuid.UUID, v secrets.Value) error
	Get(ctx context.Context, orgID, sourceID uuid.UUID) (secrets.Value, error)
}

// Connectors knows how the server reaches an AWS account or a GitHub
// organization: what must be stored with the source, and the scan target
// built from it.
type Connectors struct {
	creds      SourceCredentials
	githubHost string
}

// NewConnectors returns the use case. githubHost is the host of
// CRYPTOMAP_GITHUB_URL: the only place the server clones from.
func NewConnectors(creds SourceCredentials, githubHost string) (*Connectors, error) {
	if creds == nil || githubHost == "" {
		return nil, errors.New("connectors need a credential store and the GitHub host")
	}
	return &Connectors{creds: creds, githubHost: strings.ToLower(githubHost)}, nil
}

// checkAWS validates what a user typed for an AWS source.
func checkAWS(account, roleARN, externalID string) (string, awsAccess, error) {
	account = strings.TrimSpace(account)
	a := awsAccess{RoleARN: strings.TrimSpace(roleARN), ExternalID: strings.TrimSpace(externalID)}
	if !awsAccountID.MatchString(account) {
		return "", a, fmt.Errorf("%w: an AWS account id is 12 digits", store.ErrInvalid)
	}
	m := awsRoleARN.FindStringSubmatch(a.RoleARN)
	switch {
	case m == nil:
		return "", a, fmt.Errorf("%w: the role ARN must look like arn:aws:iam::%s:role/<name>", store.ErrInvalid, account)
	case m[2] != account:
		return "", a, fmt.Errorf("%w: the role is in account %s, not %s", store.ErrInvalid, m[2], account)
	case !awsExternalID.MatchString(a.ExternalID) || len(a.ExternalID) > maxExternalID:
		return "", a, fmt.Errorf("%w: the external id is 2 to %d letters, digits or any of +=,.@:/-", store.ErrInvalid, maxExternalID)
	}
	return account, a, nil
}

// githubRef normalizes "<host>/org" or "<host>/org/repo", with or without
// "https://". Anything else, a local path above all, is refused: the server
// never scans its own disk.
func (c *Connectors) githubRef(ref string) (string, error) {
	r := strings.TrimSpace(ref)
	r = strings.TrimPrefix(strings.TrimPrefix(r, "https://"), "http://")
	parts := strings.Split(strings.TrimSuffix(strings.Trim(r, "/"), ".git"), "/")
	bad := fmt.Errorf("%w: write the organization as %s/<org>, or one repository as %s/<org>/<repo>", store.ErrInvalid, c.githubHost, c.githubHost)
	if len(parts) < 2 || len(parts) > 3 || !strings.EqualFold(parts[0], c.githubHost) {
		return "", bad
	}
	for _, p := range parts[1:] {
		if !githubPart.MatchString(p) || p == "." || p == ".." {
			return "", bad
		}
	}
	parts[0] = c.githubHost
	// GitHub names are case-insensitive: one spelling, one source.
	return strings.ToLower(strings.Join(parts, "/")), nil
}

// Target builds the scan target of an AWS or repo source from its stored
// credentials. The target's params hold secrets: never log them.
func (c *Connectors) Target(ctx context.Context, src model.Source) (collector.Target, error) {
	switch src.Kind {
	case KindAWS:
		v, err := c.creds.Get(ctx, src.OrgID, src.ID)
		if errors.Is(err, ErrNoCredentials) {
			// Without a role the SDK would use the server's own credentials.
			return collector.Target{}, fmt.Errorf("%w: AWS account %s has no role to assume; add the account again with its role ARN and external id", ErrNoCredentials, src.Ref)
		}
		if err != nil {
			return collector.Target{}, err
		}
		var a awsAccess
		if err := json.Unmarshal(v.Reveal(), &a); err != nil {
			return collector.Target{}, fmt.Errorf("stored credentials of source %s are not readable", src.ID)
		}
		if _, _, err := checkAWS(src.Ref, a.RoleARN, a.ExternalID); err != nil {
			return collector.Target{}, fmt.Errorf("stored credentials of source %s: %w", src.ID, err)
		}
		// Assuming the customer's role with their external id is the proof
		// of access; the collector also checks the account it lands in.
		return collector.Target{
			Kind: collector.TargetAWSAccount, Ref: src.Ref, OwnershipProven: true,
			Params: map[string]string{paramRoleARN: a.RoleARN, paramExternalID: a.ExternalID},
		}, nil
	case KindRepo:
		ref, err := c.githubRef(src.Ref)
		if err != nil {
			return collector.Target{}, fmt.Errorf("source %s: %w", src.ID, err)
		}
		t := collector.Target{Kind: collector.TargetRepo, Ref: ref, OwnershipProven: true, Params: map[string]string{}}
		v, err := c.creds.Get(ctx, src.OrgID, src.ID)
		switch {
		case errors.Is(err, ErrNoCredentials): // public repositories only
		case err != nil:
			return collector.Target{}, err
		default:
			var a repoAccess
			if err := json.Unmarshal(v.Reveal(), &a); err != nil {
				return collector.Target{}, fmt.Errorf("stored credentials of source %s are not readable", src.ID)
			}
			t.Params[paramToken] = a.Token
		}
		return t, nil
	}
	return collector.Target{}, fmt.Errorf("%w: a %s source has no connector", store.ErrInvalid, src.Kind)
}

// seal stores v as the source's credentials.
func (c *Connectors) seal(ctx context.Context, src model.Source, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode credentials: %w", err)
	}
	return c.creds.Set(ctx, src.OrgID, src.ID, secrets.NewValue(raw))
}

// errNoConnectors is returned when the server was built without connectors.
var errNoConnectors = errors.New("AWS and GitHub sources are not set up on this server")

// WithConnectors lets AWS accounts and GitHub organizations be added and scanned.
func (s *Sources) WithConnectors(c *Connectors) *Sources {
	s.connectors = c
	return s
}

// CreateAWS adds an AWS account, read through a role the customer created
// with the read-only policy (deploy/aws/readonly-policy.json). The role ARN
// and external id are stored encrypted and never returned.
func (s *Sources) CreateAWS(ctx context.Context, orgID uuid.UUID, account, roleARN, externalID, displayName string) (model.Source, error) {
	if s.connectors == nil {
		return model.Source{}, fmt.Errorf("%w: %w", store.ErrInvalid, errNoConnectors)
	}
	ref, access, err := checkAWS(account, roleARN, externalID)
	if err != nil {
		return model.Source{}, err
	}
	return s.createConnected(ctx, orgID, KindAWS, ref, displayName, access)
}

// CreateGitHub adds a GitHub organization (or one repository). The token is
// optional: without one only public repositories are read. It is stored
// encrypted and never returned.
func (s *Sources) CreateGitHub(ctx context.Context, orgID uuid.UUID, ref, token, displayName string) (model.Source, error) {
	if s.connectors == nil {
		return model.Source{}, fmt.Errorf("%w: %w", store.ErrInvalid, errNoConnectors)
	}
	ref, err := s.connectors.githubRef(ref)
	if err != nil {
		return model.Source{}, err
	}
	token = strings.TrimSpace(token)
	if strings.ContainsAny(token, " \t\r\n") {
		return model.Source{}, fmt.Errorf("%w: a GitHub token has no spaces", store.ErrInvalid)
	}
	var access any
	if token != "" {
		access = repoAccess{Token: token}
	}
	return s.createConnected(ctx, orgID, KindRepo, ref, displayName, access)
}

func (s *Sources) createConnected(ctx context.Context, orgID uuid.UUID, kind, ref, displayName string, access any) (model.Source, error) {
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = ref
	}
	src, err := s.store.CreateSource(ctx, orgID, model.Source{Kind: kind, Ref: ref, DisplayName: displayName}, s.now())
	if err != nil {
		return model.Source{}, fmt.Errorf("add %s source %s: %w", kind, ref, err)
	}
	if access != nil {
		if err := s.connectors.seal(ctx, src, access); err != nil {
			return model.Source{}, fmt.Errorf("add %s source %s: %w", kind, ref, err)
		}
	}
	s.log.InfoContext(ctx, "source added", "org", orgID, "source", src.ID, "kind", src.Kind, "ref", src.Ref)
	return src, nil
}
