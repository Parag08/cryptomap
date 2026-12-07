// Package aws is the read-only AWS connector: one collector that reads the
// cryptographic configuration of an account (KMS keys, ACM and IAM
// certificates, load balancer TLS policies, CloudFront distributions and API
// Gateway custom domains).
//
// It reads metadata and public certificates only, and makes no call that
// changes anything: clients.go lists every call.
package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/model"
)

// Name is the collector's name in the registry. Its observations carry the
// name of the sub-collector that made them (SourceKMS, ...).
const Name = "aws"

// Sources of the observations, one per sub-collector.
const (
	SourceKMS        = "aws.kms"
	SourceACM        = "aws.acm"
	SourceELBv2      = "aws.elbv2"
	SourceCloudFront = "aws.cloudfront"
	SourceAPIGateway = "aws.apigateway"
	SourceIAM        = "aws.iam"
)

// Target params of an AWS account target.
const (
	// ParamProfile names a profile of the shared AWS config files. Without
	// it the SDK's default credential chain is used.
	ParamProfile = "profile"
	// ParamRoleARN is a role to assume (sts:AssumeRole) with those
	// credentials; ParamExternalID is the external id its trust policy asks
	// for.
	ParamRoleARN    = "role_arn"
	ParamExternalID = "external_id"
)

// allRegions is the CRYPTOMAP_AWS_REGIONS value for "every enabled region".
const allRegions = "all"

func init() {
	collector.Register(collector.Registration{
		Name:  Name,
		Kinds: []collector.TargetKind{collector.TargetAWSAccount},
		New:   func(d collector.Deps) (collector.Collector, error) { return New(d) },
	})
}

// Collector scans one AWS account.
type Collector struct {
	cfg config.AWS
	log *slog.Logger
	// connect returns the clients for a target. Tests replace it.
	connect func(context.Context, config.AWS, collector.Target) (Clients, error)
	now     func() time.Time
}

// New checks the AWS settings.
func New(d collector.Deps) (*Collector, error) {
	cfg := d.AWS
	if len(cfg.Regions) == 0 || cfg.HomeRegion == "" || cfg.MaxAttempts < 1 || cfg.RetryMaxBackoff <= 0 {
		return nil, errors.New("CRYPTOMAP_AWS_REGIONS, CRYPTOMAP_AWS_HOME_REGION, CRYPTOMAP_AWS_MAX_ATTEMPTS and CRYPTOMAP_AWS_RETRY_MAX_BACKOFF must be set")
	}
	if slices.Contains(cfg.Regions, allRegions) && len(cfg.Regions) > 1 {
		return nil, fmt.Errorf("CRYPTOMAP_AWS_REGIONS is %q or a list of regions, not both", allRegions)
	}
	log := d.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Collector{cfg: cfg, log: log, connect: connect, now: time.Now}, nil
}

// Name implements collector.Collector.
func (*Collector) Name() string { return Name }

var accountID = regexp.MustCompile(`^[0-9]{12}$`)

// scan is one run over one account.
type scan struct {
	ctx       context.Context //nolint:containedctx // one scan, one context; it never outlives Collect
	clients   Clients
	emit      collector.Emitter
	account   string
	partition string // "aws", "aws-cn", "aws-us-gov"
	ownerTags []string
	now       func() time.Time
}

// Collect reads the account named by t.Ref. The credentials must belong to
// that account: this is the ownership proof for a cloud target, so
// t.OwnershipProven is not consulted.
func (c *Collector) Collect(ctx context.Context, t collector.Target, emit collector.Emitter) error {
	if t.Kind != collector.TargetAWSAccount {
		return fmt.Errorf("aws: cannot scan a %s target", t.Kind)
	}
	if !accountID.MatchString(t.Ref) {
		return errors.New("aws: the target is not a 12-digit account id")
	}
	if t.Params[ParamExternalID] != "" && t.Params[ParamRoleARN] == "" {
		return errors.New("aws: an external id needs a role to assume")
	}
	clients, err := c.connect(ctx, c.cfg, t)
	if err != nil {
		return fmt.Errorf("aws: %w", err)
	}
	who, err := clients.STS().GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return fmt.Errorf("aws: identify the caller: %w", err)
	}
	if got := sdk.ToString(who.Account); got != t.Ref {
		return fmt.Errorf("aws: the credentials belong to account %s, not %s", got, t.Ref)
	}
	s := &scan{
		ctx: ctx, clients: clients, emit: emit, account: t.Ref, partition: "aws",
		ownerTags: c.cfg.OwnerTagKeys, now: c.now,
	}
	if a, err := arn.Parse(sdk.ToString(who.Arn)); err == nil && a.Partition != "" {
		s.partition = a.Partition
	}

	regions, err := c.regions(s)
	if err != nil {
		return err
	}
	c.log.Info("aws scan", "account", s.account, "regions", len(regions))
	for _, sub := range []func(){s.iam, s.cloudfront} {
		if sub(); ctx.Err() != nil {
			return fmt.Errorf("aws: %w", ctx.Err())
		}
	}
	for _, region := range regions {
		for _, sub := range []func(string){s.kms, s.acm, s.elbv2, s.apigateway} {
			if sub(region); ctx.Err() != nil {
				return fmt.Errorf("aws: %w", ctx.Err())
			}
		}
	}
	return nil
}

// regions returns the regions to scan: those enabled for the account, cut
// down to CRYPTOMAP_AWS_REGIONS. A configured region that is not enabled is
// reported and skipped.
func (c *Collector) regions(s *scan) ([]string, error) {
	all := slices.Contains(c.cfg.Regions, allRegions)
	out, err := s.clients.EC2().DescribeRegions(s.ctx, &ec2.DescribeRegionsInput{})
	if err != nil {
		if all || s.ctx.Err() != nil {
			return nil, fmt.Errorf("aws: list the account's regions: %w", err)
		}
		// The list is only a check when the regions are named.
		s.fail(Name, "", "", fmt.Errorf("list the account's regions (scanning the configured ones unchecked): %w", err))
		return slices.Clone(c.cfg.Regions), nil
	}
	var enabled []string
	for _, r := range out.Regions {
		enabled = append(enabled, sdk.ToString(r.RegionName))
	}
	slices.Sort(enabled)
	if all {
		return enabled, nil
	}
	var regions []string
	for _, r := range c.cfg.Regions {
		if !slices.Contains(enabled, r) {
			s.fail(Name, r, "", errors.New("the region is not enabled for the account; skipped"))
			continue
		}
		if !slices.Contains(regions, r) {
			regions = append(regions, r)
		}
	}
	return regions, nil
}

// connect loads credentials the way the target asks: a named profile or the
// default chain, then optionally a role assumed with them.
func connect(ctx context.Context, cfg config.AWS, t collector.Target) (Clients, error) {
	opts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(cfg.HomeRegion),
		awsconfig.WithRetryer(func() sdk.Retryer {
			return retry.NewStandard(func(o *retry.StandardOptions) {
				o.MaxAttempts = cfg.MaxAttempts
				o.MaxBackoff = cfg.RetryMaxBackoff
			})
		}),
	}
	if p := t.Params[ParamProfile]; p != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(p))
	}
	sdkCfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("load credentials: %w", err)
	}
	if role := t.Params[ParamRoleARN]; role != "" {
		provider := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(sdkCfg), role, func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = "cryptomap-scan"
			if id := t.Params[ParamExternalID]; id != "" {
				o.ExternalID = sdk.String(id)
			}
		})
		sdkCfg.Credentials = sdk.NewCredentialsCache(provider)
	}
	return sdkClients{cfg: sdkCfg}, nil
}

// observe emits one observation about the resource arn.
func (s *scan) observe(source string, kind model.ObsKind, version int, resourceARN string, p any) {
	body, err := json.Marshal(p)
	if err != nil { // payloads are plain structs
		s.fail(source, "", resourceARN, fmt.Errorf("encode the observation: %w", err))
		return
	}
	s.emit.Observation(model.Observation{
		Source: source, ObservedAt: s.now().UTC(), Subject: model.SubjectRef{ARN: resourceARN},
		Kind: kind, PayloadVersion: version, Payload: body,
	})
}

// fail records a failure for one region or resource; the scan carries on. A
// cancelled scan reports the cancellation once, from Collect.
func (s *scan) fail(source, region, resourceARN string, err error) {
	if s.ctx.Err() != nil {
		return
	}
	msg := err.Error()
	if region != "" {
		msg = region + ": " + msg
	}
	s.emit.Error(model.ScanError{Source: source, Subject: model.SubjectRef{ARN: resourceARN}, At: s.now().UTC(), Message: msg})
}

// owner picks the resource's owner from its tags: the first of
// CRYPTOMAP_AWS_OWNER_TAG_KEYS that has a value. No other tag is kept.
func (s *scan) owner(tags map[string]string) string {
	keys := slices.Sorted(maps.Keys(tags)) // "Owner" before "owner", every time
	for _, want := range s.ownerTags {
		for _, k := range keys {
			if v := strings.TrimSpace(tags[k]); strings.EqualFold(k, want) && v != "" {
				return v
			}
		}
	}
	return ""
}

// arn builds an ARN in the account's partition.
func (s *scan) arn(service, region, account, resource string) string {
	return arn.ARN{Partition: s.partition, Service: service, Region: region, AccountID: account, Resource: resource}.String()
}

// orEmpty keeps JSON arrays arrays.
func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
