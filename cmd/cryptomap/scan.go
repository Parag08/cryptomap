package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/collector"
	_ "github.com/Parag08/cryptomap/internal/collector/all" // registers the collectors
	"github.com/Parag08/cryptomap/internal/collector/external/discover"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/pipeline"
	"github.com/Parag08/cryptomap/internal/export"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/store/postgres"
)

// exitFindings is the exit code of a scan that ran and found something
// --fail-on names. Every other failure exits 1.
const exitFindings = 2

// exitCodeError carries the process exit code for main.
type exitCodeError struct {
	code int
	err  error
}

func (e *exitCodeError) Error() string { return e.err.Error() }
func (e *exitCodeError) Unwrap() error { return e.err }

const (
	formatTable = "table"
	formatJSON  = "json"
	formatCBOM  = "cbom"
	formatCSV   = "csv"
)

func newScanCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan something you own and report its cryptography",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newScanDomainCmd(), newScanAWSCmd(), newScanRepoCmd(), newScanAllCmd())
	return cmd
}

var formats = []string{formatTable, formatJSON, formatCBOM, formatCSV}

type scanFlags struct {
	hostsFile string
	ports     string
	owned     bool
	out       string
	format    string
	failOn    []string
	discover  bool
	db        bool
	push      bool
}

func newScanDomainCmd() *cobra.Command {
	var f scanFlags
	cmd := &cobra.Command{
		Use:   "domain <root> --i-own-this [--hosts file] [--discover] [--ports 443,8443] [--format table|json|cbom|csv] [--out file] [--fail-on high]",
		Short: "Probe the TLS, SSH and mail endpoints of a domain you own",
		Long: `Connects to each endpoint, records the key exchange, protocol versions and
certificate chain it offers, and reports what a quantum computer will break,
with a risk score for each finding and two readiness scores for the whole.

The scan opens real connections, so it runs only with --i-own-this: your
statement that you own, or are authorized to assess, every host scanned.

Targets. Without --hosts, the hosts are discovered: <root> itself plus every
name under it found in certificate transparency logs that still resolves.
Discovery asks the CT log and the DNS resolvers only, never the hosts. With
--hosts, the file replaces discovery and lists the hosts, one "host" or
"host:port" per line; blank lines and lines starting with # are skipped.
--hosts with --discover scans both; --discover=false without --hosts scans
<root> alone. A host without a port is probed on each port of --ports, or of
CRYPTOMAP_SCAN_PORTS when the flag is absent. A port listed in
CRYPTOMAP_SCAN_SSH_PORTS is probed as SSH, one in CRYPTOMAP_SCAN_SMTP_PORTS as
mail (STARTTLS), any other as TLS. With discovery, the domain's MX hosts are
probed on the mail ports as well.

Output. --format table (the default) prints a summary and the findings,
highest risk first. --format json prints the full inventory; its schema is
in docs/output-schema.md. --format cbom prints it as a CycloneDX 1.6
cryptography bill of materials, --format csv the findings as CSV with a
header row. --out writes the report to a file instead of
standard output. Logs go to standard error.

Storing. With --db, or whenever CRYPTOMAP_DATABASE_URL is set, the scan is
also stored in the database as a scan run of the domain, where the dashboard
shows it; --db=false prints the report only. The database must be migrated
(cryptomap migrate up) and hold exactly one organization. A scan
limited with --hosts, --ports or --discover=false is stored as partial, so
it never closes findings on what it did not scan. The domain is
stored as an unverified source: --i-own-this covers this scan, not scans
the server runs later.

Exit codes. 0: the scan ran. 1: it could not run, or no endpoint answered.
2: it ran and a finding matched --fail-on. --fail-on takes a severity
(critical, high, medium, low, info: that severity or worse) or a rule id
(such as pq.kex.classical-only), and may be repeated or comma-separated.

No configuration is needed. Probe timeout, rate, concurrency, ports and TLS
groups come from the CRYPTOMAP_SCAN_* variables; the CT log, DNS resolvers
and the cap on discovered hosts from CRYPTOMAP_CTLOG_*, CRYPTOMAP_DNS_RESOLVERS
and CRYPTOMAP_SCAN_MAX_HOSTS (see .env.example).`,
		Example: `  cryptomap scan domain example.com --i-own-this
  cryptomap scan domain example.com --i-own-this --hosts hosts.txt --format json --out report.json
  cryptomap scan domain example.com --i-own-this --fail-on high`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error { return runScanDomain(cmd, args[0], f) },
	}
	cmd.Flags().StringVar(&f.hostsFile, "hosts", "", `file of hosts to probe, one "host" or "host:port" per line`)
	cmd.Flags().BoolVar(&f.discover, "discover", false, "find subdomains in certificate transparency logs (default: on without --hosts, off with it)")
	cmd.Flags().StringVar(&f.ports, "ports", "", "comma-separated ports for hosts given without one (default: CRYPTOMAP_SCAN_PORTS)")
	cmd.Flags().BoolVar(&f.owned, "i-own-this", false, "confirm you own, or are authorized to assess, every host scanned")
	addReportFlags(cmd, &f, true)
	return cmd
}

// addReportFlags adds the flags every scan command shares. --db is left out
// for a command whose result is not one source's scan run.
func addReportFlags(cmd *cobra.Command, f *scanFlags, db bool) {
	if db {
		cmd.Flags().BoolVar(&f.db, "db", false, "also store the scan in the database at CRYPTOMAP_DATABASE_URL (default: on when that variable is set, off with --push)")
		cmd.Flags().BoolVar(&f.push, "push", false, "also send the scan to the server at CRYPTOMAP_SERVER_URL, with the API token in CRYPTOMAP_API_TOKEN")
	}
	cmd.Flags().StringVar(&f.out, "out", "", "write the report to this file instead of standard output")
	cmd.Flags().StringVar(&f.format, "format", formatTable, "table, json, cbom or csv")
	cmd.Flags().StringSliceVar(&f.failOn, "fail-on", nil, "exit 2 when a finding has this severity or worse, or this rule id")
}

// scanEnv is what every scan command needs once its flags are checked:
// configuration, the classification data and where the result goes.
type scanEnv struct {
	gen    config.General
	scan   config.Scan
	rk     config.Risk
	aws    config.AWS
	code   config.Code
	db     config.Database
	jobs   config.Jobs
	ov     config.Overview
	push   config.Push
	log    *slog.Logger
	reg    *classify.Registry
	engine *pipeline.Engine
	fail   failOn
	// store is whether the scan is also written to the database.
	store bool
	// send is whether the scan is also pushed to a server.
	send bool
}

// newScanEnv checks the report flags and loads the configuration and data
// files. Nothing is connected to yet: every mistake that can be found
// without scanning is found here.
func newScanEnv(cmd *cobra.Command, f scanFlags) (*scanEnv, error) {
	if !slices.Contains(formats, f.format) {
		return nil, fmt.Errorf("--format must be one of %s, got %q", strings.Join(formats, ", "), f.format)
	}
	// pflag turns --fail-on "" into an empty list, which would gate nothing.
	if cmd.Flags().Changed("fail-on") && len(f.failOn) == 0 {
		return nil, errors.New("--fail-on is empty: give a severity or a rule id")
	}
	src, err := config.FromOS()
	if err != nil {
		return nil, err
	}
	var e scanEnv
	if err := config.Load(src, &e.gen, &e.scan, &e.rk, &e.aws, &e.code); err != nil {
		return nil, err
	}
	if e.log, err = newLogger(cmd.ErrOrStderr(), e.gen.LogLevel); err != nil {
		return nil, err
	}
	if db := cmd.Flags().Lookup("db"); db != nil {
		e.store = f.db
		if !db.Changed {
			e.store = src.Has("CRYPTOMAP_DATABASE_URL") && !f.push
		}
	}
	if f.push {
		// A scan goes to the server or straight into its database, not both:
		// stored twice it would be two runs of one scan.
		if e.store {
			return nil, errors.New("--push and --db cannot be used together: the server stores a pushed scan")
		}
		if err := config.Load(src, &e.push); err != nil {
			return nil, fmt.Errorf("--push: %w", err)
		}
		if _, err := pushEndpoint(e.push.ServerURL); err != nil {
			return nil, fmt.Errorf("--push: %w", err)
		}
		e.send = true
	}
	if e.store {
		// Loaded before the scan, so a missing URL fails before the first connection.
		if err := config.Load(src, &e.db, &e.jobs, &e.ov); err != nil {
			return nil, fmt.Errorf("--db: %w", err)
		}
	}
	fsys := data.FS(e.gen.DataDir)
	if e.reg, err = classify.Load(fsys, e.log); err != nil {
		return nil, err
	}
	if e.engine, err = pipeline.New(fsys, e.reg); err != nil {
		return nil, err
	}
	if e.fail, err = parseFailOn(f.failOn, e.engine.RuleIDs()); err != nil {
		return nil, err
	}
	return &e, nil
}

// scanOf builds the scan of one kind of target from the collector registry.
func (e *scanEnv) scanOf(kind collector.TargetKind) (*service.Scan, error) {
	collectors, err := collector.For(kind, collector.Deps{
		Scan: e.scan, AWS: e.aws, Code: e.code, DataDir: e.gen.DataDir, RulesDir: e.gen.RulesDir, Algorithms: e.reg, Logger: e.log,
	})
	if err != nil {
		return nil, err
	}
	return service.NewScan(collectors, e.engine, e.log,
		service.ScanConfig{CertExpiryWarnDays: e.scan.CertExpiryWarnDays, DefaultSecrecyYears: e.rk.DefaultSecrecyYears}, time.Now), nil
}

// defaultPorts is CRYPTOMAP_SCAN_PORTS as a target param.
func (e *scanEnv) defaultPorts() string {
	ports := make([]string, len(e.scan.Ports))
	for i, p := range e.scan.Ports {
		ports[i] = strconv.Itoa(p)
	}
	return strings.Join(ports, ",")
}

// run scans one target, stores the scan when asked to, and reports it.
// limited marks a scan that covers only part of its source.
func (e *scanEnv) run(cmd *cobra.Command, f scanFlags, svc *service.Scan, target collector.Target, limited bool) error {
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var (
		res service.ScanResult
		err error
	)
	if e.store {
		versions := service.RunsConfig{RegistryVersion: e.reg.Version(), RulesVersion: e.engine.RulesVersion(), MaxStoredErrors: e.jobs.MaxStoredErrors}
		sizes := service.ReadinessConfig{TopFindings: e.ov.TopFindings, TrendRuns: e.ov.TrendRuns}
		res, err = scanIntoDatabase(ctx, e.db, versions, sizes, e.engine, e.log, svc, target, limited)
	} else {
		res, err = svc.Run(ctx, target)
	}
	if err != nil {
		return err
	}
	if !e.send {
		return e.report(cmd, f, res)
	}
	res.Limited = limited
	run, pushErr := pushScan(ctx, e.push, res)
	if pushErr == nil {
		e.log.InfoContext(ctx, "scan pushed", "server", e.push.ServerURL, "scan_run", run.ID, "status", run.Status)
	}
	// The report is still written when the push fails; the push failure is
	// what the command then exits with.
	return cmp.Or(pushErr, e.report(cmd, f, res))
}

// report writes the report and turns the result into the exit code.
func (e *scanEnv) report(cmd *cobra.Command, f scanFlags, res service.ScanResult) error {
	rep := export.NewReport(res)
	if err := writeReport(cmd.OutOrStdout(), f, rep, e.reg); err != nil {
		return err
	}
	if err := res.Checked(); err != nil {
		return err
	}
	if matched := e.fail.matches(rep); len(matched) > 0 {
		return &exitCodeError{code: exitFindings, err: fmt.Errorf("%d finding(s) match --fail-on %s; the worst: %s on %s (%s, risk %.1f)",
			len(matched), strings.Join(f.failOn, ","), matched[0].RuleID, matched[0].Asset.Natural, matched[0].Severity, matched[0].RiskScore)}
	}
	return nil
}

// domainName checks and lower-cases a <root> argument.
func domainName(root string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(root, "."))
	if name == "" || strings.ContainsAny(name, " /:,") {
		return "", fmt.Errorf("%q is not a domain name", root)
	}
	return name, nil
}

func runScanDomain(cmd *cobra.Command, root string, f scanFlags) error {
	// Everything that can be checked is checked before the first connection.
	if !f.owned {
		return fmt.Errorf("%w: pass --i-own-this to confirm you own, or are authorized to assess, %s and every host in --hosts",
			collector.ErrOwnershipNotProven, root)
	}
	name, err := domainName(root)
	if err != nil {
		return err
	}
	e, err := newScanEnv(cmd, f)
	if err != nil {
		return err
	}
	target := collector.Target{Kind: collector.TargetDomain, Ref: name, OwnershipProven: true}
	target.Params = map[string]string{collector.ParamPorts: cmp.Or(f.ports, e.defaultPorts())}
	if f.hostsFile != "" {
		hosts, err := readHosts(f.hostsFile)
		if err != nil {
			return err
		}
		target.Params[collector.ParamHosts] = strings.Join(hosts, ",")
	}
	if !cmd.Flags().Changed("discover") {
		f.discover = f.hostsFile == ""
	}
	svc, err := e.scanOf(target.Kind)
	if err != nil {
		return err
	}
	if f.discover {
		target.Params[collector.ParamDiscover] = "true"
		discoverer, err := discover.New(e.scan)
		if err != nil {
			return err
		}
		svc.WithDiscovery(discoverer)
	}
	// A scan of listed hosts, chosen ports or the root alone says nothing
	// about the rest of the domain.
	limited := f.hostsFile != "" || cmd.Flags().Changed("ports") || !f.discover
	return e.run(cmd, f, svc, target, limited)
}

// scanIntoDatabase runs the scan as a scan run of the organization's source
// for the target. A scan that ran is returned even when its run was stored
// as failed (nothing answered), so the report is still printed. A run that
// completes also stores the readiness scores, as a run on the server does.
func scanIntoDatabase(ctx context.Context, db config.Database, cfg service.RunsConfig, sizes service.ReadinessConfig, scoring service.Scoring, log *slog.Logger, svc *service.Scan, target collector.Target, limited bool) (service.ScanResult, error) {
	pool, err := postgres.Open(ctx, db.URL.Reveal())
	if err != nil {
		return service.ScanResult{}, fmt.Errorf("--db (use --db=false to scan without storing): %w", err)
	}
	defer pool.Close()
	orgs, err := postgres.NewAuthStore(pool).OrgIDs(ctx)
	if err != nil {
		return service.ScanResult{}, fmt.Errorf("--db: %w (is the database migrated? run `cryptomap migrate up`)", err)
	}
	if len(orgs) != 1 {
		return service.ScanResult{}, fmt.Errorf("--db: the database holds %d organizations; storing a scan from the command line needs exactly one", len(orgs))
	}
	st := postgres.NewStore(pool)
	scores, err := service.NewReadiness(st, scoring, sizes, time.Now)
	if err != nil {
		return service.ScanResult{}, fmt.Errorf("--db: %w", err)
	}
	runs := service.NewScanRuns(st, log, cfg, time.Now).WithReadiness(scores)
	source, err := runs.EnsureSource(ctx, orgs[0], service.SourceKind(target.Kind), target.Ref)
	if err != nil {
		return service.ScanResult{}, fmt.Errorf("--db: %w", err)
	}
	run, err := runs.Create(ctx, orgs[0], source.ID)
	if err != nil {
		return service.ScanResult{}, fmt.Errorf("--db: %w", err)
	}
	var (
		res service.ScanResult
		ran bool
	)
	done, err := runs.Execute(ctx, orgs[0], run.ID, func(ctx context.Context, _ model.Source, ov service.ScanOverrides) (service.ScanResult, error) {
		var err error
		res, err = svc.RunWith(ctx, target, ov)
		ran = err == nil
		res.Limited = limited
		return res, err
	})
	switch {
	case err == nil, ran && errors.Is(err, service.ErrScanFailed):
		log.InfoContext(ctx, "scan stored", "scan_run", run.ID, "source", source.ID, "status", string(done.Status))
		return res, nil
	case errors.Is(err, service.ErrScanFailed):
		return service.ScanResult{}, err
	}
	// The scan was interrupted or could not be stored. Do not leave its run running.
	if abandonErr := runs.Abandon(context.WithoutCancel(ctx), orgs[0], run.ID, err.Error()); abandonErr != nil {
		err = errors.Join(err, abandonErr)
	}
	return service.ScanResult{}, err
}

// readHosts reads a --hosts file. The entries are validated by the collector.
func readHosts(path string) ([]string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, fmt.Errorf("--hosts: %w", err)
	}
	var hosts []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if strings.ContainsAny(text, " \t,") {
			return nil, fmt.Errorf("--hosts: %s line %d: want one host or host:port, got %q", path, line, text)
		}
		hosts = append(hosts, text)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("--hosts: read %s: %w", path, err)
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("--hosts: %s lists no host", path)
	}
	return hosts, nil
}

// writeReport renders the report and writes it to --out or to stdout. The
// file is written only once the report rendered completely.
func writeReport(stdout io.Writer, f scanFlags, rep export.Report, algs export.Algorithms) error {
	var buf bytes.Buffer
	render := export.WriteTable
	switch f.format {
	case formatJSON:
		render = export.WriteJSON
	case formatCSV:
		render = export.WriteCSV
	case formatCBOM:
		render = func(w io.Writer, rep export.Report) error { return export.WriteCBOM(w, rep, algs) }
	}
	if err := render(&buf, rep); err != nil {
		return err
	}
	if f.out == "" {
		if _, err := stdout.Write(buf.Bytes()); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
		return nil
	}
	if err := replaceFile(f.out, buf.Bytes()); err != nil {
		return fmt.Errorf("--out: %w", err)
	}
	return nil
}

// replaceFile writes data to path through a temporary file in the same
// directory. The result is readable by the owner only, whatever the mode of a
// file it replaces, and a failed write leaves the previous file untouched. A
// symbolic link is followed, so the file it points to is the one replaced.
func replaceFile(path string, data []byte) (err error) {
	if info, statErr := os.Lstat(path); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
		if path, err = filepath.EvalSymlinks(path); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*") // created with mode 0600
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// failOn is the parsed --fail-on: the severities and rule ids that fail the scan.
type failOn struct {
	severities []model.Severity
	rules      []string
}

func parseFailOn(values, ruleIDs []string) (failOn, error) {
	var (
		f    failOn
		errs []error
	)
	all := export.Severities() // most severe first
	for _, v := range values {
		v = strings.TrimSpace(v)
		if i := slices.Index(all, model.Severity(v)); i >= 0 {
			for _, s := range all[:i+1] {
				if !slices.Contains(f.severities, s) {
					f.severities = append(f.severities, s)
				}
			}
			continue
		}
		if slices.Contains(ruleIDs, v) {
			f.rules = append(f.rules, v)
			continue
		}
		errs = append(errs, fmt.Errorf("--fail-on %q is neither a severity (critical, high, medium, low, info) nor a rule id (%s)",
			v, strings.Join(ruleIDs, ", ")))
	}
	return f, errors.Join(errs...)
}

// matches returns the findings that fail the scan, in report order (highest
// risk first).
func (f failOn) matches(rep export.Report) []export.Finding {
	var out []export.Finding
	for _, finding := range rep.Findings {
		if slices.Contains(f.severities, finding.Severity) || slices.Contains(f.rules, finding.RuleID) {
			out = append(out, finding)
		}
	}
	return out
}
