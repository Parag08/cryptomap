package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/collector/aws"
	"github.com/Parag08/cryptomap/internal/collector/external/discover"
	"github.com/Parag08/cryptomap/internal/service"
)

// reportHelp is the part of every scan command's help that is the same as
// for `scan domain`.
const reportHelp = `
Output, storing and exit codes are those of "scan domain": --format table
(default), json, cbom or csv; --out writes the report to a file; logs go to
standard error. Exit 0: the scan ran. 1: it could not run, or found nothing
and had errors. 2: a finding matched --fail-on (a severity or a rule id).`

const storeHelp = `
With --db, or whenever CRYPTOMAP_DATABASE_URL is set, the scan is also stored
in the database as a scan run, where the dashboard shows it; --db=false
prints the report only.`

var awsAccount = regexp.MustCompile(`^[0-9]{12}$`)

type awsFlags struct {
	scanFlags
	profile    string
	roleARN    string
	externalID string
	regions    []string
}

func newScanAWSCmd() *cobra.Command {
	var f awsFlags
	cmd := &cobra.Command{
		Use:   "aws <account-id> [--profile name] [--role-arn arn --external-id id] [--regions list] [--format table|json|cbom|csv] [--out file] [--fail-on high]",
		Short: "Read the KMS keys, certificates and TLS policies of an AWS account",
		Long: `Lists the account's KMS keys, ACM and IAM certificates, load balancer
listeners with their TLS policies, CloudFront distributions and API Gateway
custom domains, and reports what a quantum computer will break. Every call
is a read: the actions needed are in deploy/aws/readonly-policy.json.

Credentials. Without flags the AWS SDK's default chain is used (environment
variables, the shared config files, SSO, an instance role). --profile names a
profile of the shared config files. --role-arn assumes a role with those
credentials, and --external-id passes the external id its trust policy asks
for. The scan refuses to start unless the credentials belong to
<account-id>, which is why there is no --i-own-this here: being able to read
the account is the proof.

Regions. --regions is "all" (every region enabled for the account) or a
list; without it CRYPTOMAP_AWS_REGIONS decides. The account-wide services
(IAM, CloudFront) are read whatever the regions. Retries come from
CRYPTOMAP_AWS_HOME_REGION, CRYPTOMAP_AWS_MAX_ATTEMPTS and
CRYPTOMAP_AWS_RETRY_MAX_BACKOFF. A region that fails is listed under errors
and the others are still read.
` + storeHelp + reportHelp,
		Example: `  cryptomap scan aws 123456789012
  cryptomap scan aws 123456789012 --profile audit --regions eu-west-1,us-east-1 --format json --out aws.json
  cryptomap scan aws 123456789012 --role-arn arn:aws:iam::123456789012:role/cryptomap-readonly --external-id 7f3c9a --fail-on high`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := awsTarget(args[0], f.profile, f.roleARN, f.externalID)
			if err != nil {
				return err
			}
			e, err := newScanEnv(cmd, f.scanFlags)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("regions") {
				if len(f.regions) == 0 || slices.Contains(f.regions, "") {
					return errors.New(`--regions is "all" or a list of regions such as eu-west-1,us-east-1`)
				}
				e.aws.Regions = f.regions
			}
			svc, err := e.scanOf(target.Kind)
			if err != nil {
				return err
			}
			// A scan of chosen regions says nothing about the others.
			limited := !slices.Contains(e.aws.Regions, "all")
			return e.run(cmd, f.scanFlags, svc, target, limited)
		},
	}
	cmd.Flags().StringVar(&f.profile, "profile", "", "profile of the shared AWS config files (default: the SDK's default credential chain)")
	cmd.Flags().StringVar(&f.roleARN, "role-arn", "", "role to assume with those credentials")
	cmd.Flags().StringSliceVar(&f.regions, "regions", nil, `regions to read: "all" or a list (default: CRYPTOMAP_AWS_REGIONS)`)
	cmd.Flags().StringVar(&f.externalID, "external-id", "", "external id the role's trust policy asks for (needs --role-arn)")
	addReportFlags(cmd, &f.scanFlags, true)
	return cmd
}

// awsTarget checks what names an AWS account before anything connects.
func awsTarget(account, profile, roleARN, externalID string) (collector.Target, error) {
	if !awsAccount.MatchString(account) {
		return collector.Target{}, fmt.Errorf("%q is not an AWS account id (12 digits)", account)
	}
	if externalID != "" && roleARN == "" {
		return collector.Target{}, errors.New("an external id needs a role to assume (--role-arn, or role_arn in the config file)")
	}
	params := map[string]string{}
	for k, v := range map[string]string{aws.ParamProfile: profile, aws.ParamRoleARN: roleARN, aws.ParamExternalID: externalID} {
		if v != "" {
			params[k] = v
		}
	}
	// The collector proves access itself: the credentials must belong to the account.
	return collector.Target{Kind: collector.TargetAWSAccount, Ref: account, OwnershipProven: true, Params: params}, nil
}

func newScanRepoCmd() *cobra.Command {
	var f scanFlags
	cmd := &cobra.Command{
		Use:   "repo <path | github.com/org/repo | github.com/org> [--format table|json|cbom|csv] [--out file] [--fail-on high]",
		Short: "Find the cryptography in source code, configuration and dependencies",
		Long: `Runs the Cryptomap rule pack over a repository with Semgrep and reads its
dependency manifests (go.mod, npm, pnpm and yarn lock files, requirements
files, poetry.lock, pom.xml, Gradle files). It reports each use of an
algorithm a quantum computer will break, with file and line, and each crypto
library whose version has no post-quantum support.

Target. A directory on this machine is scanned where it is. github.com/org/repo
is cloned (shallow), scanned and the clone deleted; github.com/org does that
for every repository of the organization the token can see, and a repository
that fails is listed under errors while the others are still scanned. Private
repositories need CRYPTOMAP_GITHUB_TOKEN, a token with read-only access to
repository contents. Nothing is ever written to GitHub. There is no
--i-own-this: the scan reads code you can already read and connects to
nothing the code names.

Semgrep must be installed (CRYPTOMAP_SEMGREP_BIN, default "semgrep"; the
Docker image ships it), and git for GitHub targets (CRYPTOMAP_GIT_BIN).
Snippets in the report are redacted: values that look like secrets are
removed before anything is printed or stored. Timeouts and snippet sizes
come from the CRYPTOMAP_SEMGREP_*, CRYPTOMAP_CODE_* and CRYPTOMAP_GITHUB_*
variables (see .env.example).
` + storeHelp + reportHelp,
		Example: `  cryptomap scan repo .
  cryptomap scan repo github.com/acme/payments --format json --out code.json
  CRYPTOMAP_GITHUB_TOKEN=... cryptomap scan repo github.com/acme --fail-on pq.code.asym-call`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(args[0]) == "" {
				return errNoRepo
			}
			e, err := newScanEnv(cmd, f)
			if err != nil {
				return err
			}
			target, err := repoTarget(args[0], e.code.GitHubURL)
			if err != nil {
				return err
			}
			svc, err := e.scanOf(target.Kind)
			if err != nil {
				return err
			}
			return e.run(cmd, f, svc, target, false)
		},
	}
	addReportFlags(cmd, &f, true)
	return cmd
}

var errNoRepo = errors.New("give a directory, github.com/org/repo or github.com/org")

// repoTarget names what `scan repo` scans. A GitHub reference is written in
// lower case (GitHub names are case-insensitive) and a directory by its full
// path, so that one repository is one stored source and "." in two
// directories is two.
func repoTarget(ref, githubURL string) (collector.Target, error) {
	if strings.TrimSpace(ref) == "" {
		return collector.Target{}, errNoRepo
	}
	host := "github.com"
	if u, err := url.Parse(githubURL); err == nil && u.Host != "" {
		host = u.Host
	}
	if strings.HasPrefix(ref, host+"/") {
		ref = host + strings.ToLower(strings.TrimPrefix(ref, host))
	} else if st, err := os.Stat(ref); err == nil && st.IsDir() {
		abs, err := filepath.Abs(ref)
		if err != nil {
			return collector.Target{}, fmt.Errorf("repository %s: %w", ref, err)
		}
		ref = abs
	}
	return collector.Target{Kind: collector.TargetRepo, Ref: ref, OwnershipProven: true}, nil
}

// scanFile is the file `scan all --config` reads.
type scanFile struct {
	Domains []struct {
		Name     string   `yaml:"name"`
		Hosts    []string `yaml:"hosts"`
		Ports    []int    `yaml:"ports"`
		Discover *bool    `yaml:"discover"`
	} `yaml:"domains"`
	AWS []struct {
		Account    string `yaml:"account"`
		Profile    string `yaml:"profile"`
		RoleARN    string `yaml:"role_arn"`
		ExternalID string `yaml:"external_id"`
	} `yaml:"aws"`
	Repos []string `yaml:"repos"`
}

// readScanFile reads and checks a scan.yaml. An unknown key is an error, so a
// misspelt one does not silently scan less.
func readScanFile(path string) (scanFile, error) {
	var sf scanFile
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return sf, fmt.Errorf("--config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&sf); err != nil && !errors.Is(err, io.EOF) {
		return sf, fmt.Errorf("--config: %s: %w", path, err)
	}
	if len(sf.Domains)+len(sf.AWS)+len(sf.Repos) == 0 {
		return sf, fmt.Errorf("--config: %s lists nothing to scan (domains, aws, repos)", path)
	}
	return sf, nil
}

func newScanAllCmd() *cobra.Command {
	var (
		f      scanFlags
		config string
	)
	cmd := &cobra.Command{
		Use:   "all --config scan.yaml [--i-own-this] [--format table|json|cbom|csv] [--out file] [--fail-on high]",
		Short: "Scan several domains, AWS accounts and repositories into one report",
		Long: `Scans everything the config file lists and builds one inventory from all of
it, so what two sources say about the same thing meets: a certificate served
by an endpoint and listed by ACM is one asset with evidence from both, and
an endpoint whose name points at a load balancer is linked to it and takes
its owner tag.

The config file:

  domains:                       # each as "scan domain"
    - name: example.com
      hosts: [www.example.com, "api.example.com:8443"]   # optional: replaces discovery
      ports: [443, 8443]         # optional: default CRYPTOMAP_SCAN_PORTS
      discover: true             # optional: default true without hosts, false with
  aws:                           # each as "scan aws"
    - account: "123456789012"    # quoted, so a leading zero is kept
      profile: audit             # optional
      role_arn: arn:aws:iam::123456789012:role/cryptomap-readonly   # optional
      external_id: 7f3c9a        # optional, with role_arn
  repos:                         # each as "scan repo"
    - .
    - github.com/acme

A key the file does not know is an error. --i-own-this is required when the
file lists a domain, and covers every host scanned. Secrets do not belong in
the file: the GitHub token is CRYPTOMAP_GITHUB_TOKEN and AWS credentials
come from the SDK's chain.

A target that cannot be scanned at all (credentials refused, a repository
that does not exist) is listed under errors with source "scan", and the
others are still scanned. The scan is not stored in the database: a stored
scan run belongs to one source, so store with the per-source commands.
` + reportHelp,
		Example: `  cryptomap scan all --config scan.yaml --i-own-this
  cryptomap scan all --config scan.yaml --i-own-this --format cbom --out cbom.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runScanAll(cmd, config, f) },
	}
	cmd.Flags().StringVar(&config, "config", "", "file listing the domains, AWS accounts and repositories to scan")
	cmd.Flags().BoolVar(&f.owned, "i-own-this", false, "confirm you own, or are authorized to assess, every host scanned")
	addReportFlags(cmd, &f, false)
	return cmd
}

func runScanAll(cmd *cobra.Command, path string, f scanFlags) error {
	if path == "" {
		return errors.New("--config is required: the file listing what to scan")
	}
	sf, err := readScanFile(path)
	if err != nil {
		return err
	}
	if len(sf.Domains) > 0 && !f.owned {
		return fmt.Errorf("%w: pass --i-own-this to confirm you own, or are authorized to assess, every domain and host in %s",
			collector.ErrOwnershipNotProven, path)
	}
	e, err := newScanEnv(cmd, f)
	if err != nil {
		return err
	}
	scans := map[collector.TargetKind]*service.Scan{}
	scanOf := func(kind collector.TargetKind) (*service.Scan, error) {
		if scans[kind] == nil {
			svc, err := e.scanOf(kind)
			if err != nil {
				return nil, err
			}
			scans[kind] = svc
		}
		return scans[kind], nil
	}
	var parts []service.Part
	for i, d := range sf.Domains {
		name, err := domainName(d.Name)
		if err != nil {
			return fmt.Errorf("--config: domains[%d]: %w", i, err)
		}
		ports := e.defaultPorts()
		if len(d.Ports) > 0 {
			list := make([]string, len(d.Ports))
			for j, p := range d.Ports {
				if p < 1 || p > 65535 {
					return fmt.Errorf("--config: domains[%d]: port %d is not between 1 and 65535", i, p)
				}
				list[j] = strconv.Itoa(p)
			}
			ports = strings.Join(list, ",")
		}
		t := collector.Target{Kind: collector.TargetDomain, Ref: name, OwnershipProven: true, Params: map[string]string{collector.ParamPorts: ports}}
		for _, h := range d.Hosts {
			if h == "" || strings.ContainsAny(h, " \t,") {
				return fmt.Errorf("--config: domains[%d]: want one host or host:port per entry, got %q", i, h)
			}
		}
		if len(d.Hosts) > 0 {
			t.Params[collector.ParamHosts] = strings.Join(d.Hosts, ",")
		}
		svc, err := scanOf(t.Kind)
		if err != nil {
			return err
		}
		if d.Discover == nil && len(d.Hosts) == 0 || d.Discover != nil && *d.Discover {
			t.Params[collector.ParamDiscover] = "true"
			discoverer, err := discover.New(e.scan)
			if err != nil {
				return err
			}
			svc.WithDiscovery(discoverer)
		}
		parts = append(parts, service.Part{Scan: svc, Target: t})
	}
	for i, a := range sf.AWS {
		t, err := awsTarget(a.Account, a.Profile, a.RoleARN, a.ExternalID)
		if err != nil {
			return fmt.Errorf("--config: aws[%d]: %w", i, err)
		}
		svc, err := scanOf(t.Kind)
		if err != nil {
			return err
		}
		parts = append(parts, service.Part{Scan: svc, Target: t})
	}
	for i, r := range sf.Repos {
		t, err := repoTarget(r, e.code.GitHubURL)
		if err != nil {
			return fmt.Errorf("--config: repos[%d]: %w", i, err)
		}
		svc, err := scanOf(t.Kind)
		if err != nil {
			return err
		}
		parts = append(parts, service.Part{Scan: svc, Target: t})
	}

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, err := service.RunAll(ctx, parts)
	if err != nil {
		return err
	}
	return e.report(cmd, f, res)
}
