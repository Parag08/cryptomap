// Package code is the source code collector: it runs the Semgrep rule pack
// over a repository and emits one CodeMatch per place a rule matched, and one
// Dependency per crypto library its manifests and lock files name.
//
// It reads only. A local directory is scanned in place; a GitHub repository is
// cloned into a temporary directory that is always removed.
package code

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/collector/code/deps"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
	"github.com/Parag08/cryptomap/rules"
)

// Name is the collector's name in the registry and the source of its
// observations.
const Name = "code.semgrep"

// rulePrefix starts the id of every rule of the pack. Semgrep puts the path
// of the rule file in front of it.
const rulePrefix = "cryptomap."

func init() {
	collector.Register(collector.Registration{
		Name:  Name,
		Kinds: []collector.TargetKind{collector.TargetRepo},
		New:   func(d collector.Deps) (collector.Collector, error) { return New(d) },
	})
}

// Collector scans repositories with Semgrep.
type Collector struct {
	cfg       config.Code
	rulesDir  string // "" for the embedded rules
	host      string // the GitHub host, "github.com"
	userAgent string
	low       globs
	redactor  *redactor
	libraries *deps.Libraries
	log       *slog.Logger
	http      *http.Client
	now       func() time.Time
	// tmp is where temporary directories are made; "" is the system's.
	tmp string
}

// ParamToken is a target param: a GitHub token to read the target with, in
// place of CRYPTOMAP_GITHUB_TOKEN. The server passes the token stored with
// the source. It is a secret: never log a target's params.
const ParamToken = "token"

// New checks the code scanner settings.
func New(d collector.Deps) (*Collector, error) {
	cfg := d.Code
	if cfg.SemgrepJobs < 1 || cfg.SemgrepMaxMemoryMB < 0 || cfg.SemgrepBin == "" || cfg.GitBin == "" || cfg.SemgrepTimeout <= 0 || cfg.CloneTimeout <= 0 || cfg.GitHubAPITimeout <= 0 {
		return nil, errors.New("CRYPTOMAP_SEMGREP_BIN, CRYPTOMAP_GIT_BIN, CRYPTOMAP_SEMGREP_TIMEOUT, CRYPTOMAP_SEMGREP_JOBS, CRYPTOMAP_CODE_CLONE_TIMEOUT and CRYPTOMAP_GITHUB_API_TIMEOUT must be set")
	}
	if cfg.SnippetMaxLines < 1 || cfg.SnippetMaxLineBytes < 1 || cfg.SecretMinLength < 1 {
		return nil, errors.New("CRYPTOMAP_CODE_SNIPPET_MAX_LINES, CRYPTOMAP_CODE_SNIPPET_MAX_LINE_BYTES and CRYPTOMAP_CODE_SECRET_MIN_LENGTH must be set")
	}
	gh, err := url.Parse(cfg.GitHubURL)
	if err != nil || gh.Host == "" && gh.Scheme != "file" {
		return nil, fmt.Errorf("CRYPTOMAP_GITHUB_URL %q is not a URL", cfg.GitHubURL)
	}
	if api, err := url.Parse(cfg.GitHubAPIURL); err != nil || api.Host == "" {
		return nil, fmt.Errorf("CRYPTOMAP_GITHUB_API_URL %q is not a URL", cfg.GitHubAPIURL)
	}
	low, err := compileGlobs(cfg.LowConfidenceGlobs)
	if err != nil {
		return nil, fmt.Errorf("CRYPTOMAP_CODE_LOW_CONFIDENCE_GLOBS: %w", err)
	}
	red, err := newRedactor(cfg.SecretMinLength)
	if err != nil {
		return nil, fmt.Errorf("CRYPTOMAP_CODE_SECRET_MIN_LENGTH: %w", err)
	}
	if cfg.ManifestMaxBytes < 1 {
		return nil, errors.New("CRYPTOMAP_CODE_MANIFEST_MAX_BYTES must be set")
	}
	libs, err := deps.LoadLibraries(data.FS(d.DataDir))
	if err != nil {
		return nil, err
	}
	log := d.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Collector{
		cfg: cfg, rulesDir: d.RulesDir, host: cmp.Or(gh.Host, "github.com"), userAgent: d.Scan.UserAgent,
		low: low, redactor: red, libraries: libs, log: log, http: &http.Client{}, now: time.Now,
	}, nil
}

// Name implements collector.Collector.
func (*Collector) Name() string { return Name }

// Collect scans the repository named by t.Ref: a local directory,
// "github.com/org/repo", or "github.com/org" for every repository of the
// organization. In an organization, a repository that cannot be cloned or
// scanned is a scan error and the others are still scanned.
func (c *Collector) Collect(ctx context.Context, t collector.Target, emit collector.Emitter) (err error) {
	if t.Kind != collector.TargetRepo {
		return fmt.Errorf("%s scans a repository, not a %s target", Name, t.Kind)
	}
	org, repo, github, err := c.githubRef(t.Ref)
	if err != nil {
		return err
	}
	token := cmp.Or(t.Params[ParamToken], c.cfg.GitHubToken.Reveal())
	rulesDir, cleanup, err := c.rules()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, cleanup()) }()

	if !github {
		return c.local(ctx, t.Ref, rulesDir, emit)
	}
	if repo != "" {
		return c.remote(ctx, org, repo, token, rulesDir, emit)
	}
	repos, err := c.listRepos(ctx, org, token)
	if err != nil {
		return err
	}
	for _, repo := range repos {
		if err := c.remote(ctx, org, repo, token, rulesDir, emit); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			name := path.Join(c.host, org, repo)
			c.log.WarnContext(ctx, "repository not scanned", "repo", name, "error", err)
			emit.Error(model.ScanError{Source: Name, Subject: model.SubjectRef{Repo: name}, At: c.now(), Message: err.Error()})
		}
	}
	return nil
}

// rules returns the directory Semgrep reads its rules from. The embedded
// rules are written to a temporary directory, which cleanup removes.
func (c *Collector) rules() (dir string, cleanup func() error, err error) {
	if c.rulesDir != "" {
		return c.rulesDir, func() error { return nil }, nil
	}
	dir, err = os.MkdirTemp(c.tmp, "cryptomap-rules-")
	if err != nil {
		return "", nil, fmt.Errorf("rules directory: %w", err)
	}
	cleanup = func() error { return os.RemoveAll(dir) }
	sub, err := fs.Sub(rules.FS(""), rules.Dir)
	if err == nil {
		err = os.CopyFS(dir, sub)
	}
	if err != nil {
		return "", nil, errors.Join(fmt.Errorf("rules directory: %w", err), cleanup())
	}
	return dir, cleanup, nil
}

// local scans a directory in place.
func (c *Collector) local(ctx context.Context, ref, rulesDir string, emit collector.Emitter) error {
	dir, err := filepath.Abs(ref)
	if err != nil {
		return fmt.Errorf("repository %s: %w", ref, err)
	}
	if st, err := os.Stat(dir); err != nil {
		return fmt.Errorf("repository %s: %w", ref, err)
	} else if !st.IsDir() {
		return fmt.Errorf("repository %s is not a directory", ref)
	}
	name := cmp.Or(c.originName(ctx, dir), "local/"+filepath.Base(dir))
	if strings.HasPrefix(strings.ToLower(name), c.host+"/") {
		// The same spelling as a clone of it: one repository, one asset.
		name = strings.ToLower(name)
	}
	return c.scan(ctx, dir, name, rulesDir, emit)
}

// remote clones one GitHub repository, scans the clone and removes it.
func (c *Collector) remote(ctx context.Context, org, repo, token, rulesDir string, emit collector.Emitter) (err error) {
	// GitHub names are case-insensitive: one spelling, one asset.
	name := strings.ToLower(path.Join(c.host, org, repo))
	dir, err := os.MkdirTemp(c.tmp, "cryptomap-clone-")
	if err != nil {
		return fmt.Errorf("repository %s: %w", name, err)
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			err = errors.Join(err, fmt.Errorf("remove the clone of %s: %w", name, rmErr))
		}
	}()
	cloneURL := strings.TrimSuffix(c.cfg.GitHubURL, "/") + "/" + org + "/" + repo + ".git"
	if err := c.clone(ctx, cloneURL, dir, token); err != nil {
		return fmt.Errorf("clone %s: %w", name, err)
	}
	return c.scan(ctx, dir, name, rulesDir, emit)
}

// report is the part of Semgrep's JSON output the collector reads.
type report struct {
	Results []report1 `json:"results"`
	Errors  []struct {
		Message string `json:"message"`
		Path    string `json:"path"`
		Level   string `json:"level"`
		Type    any    `json:"type"`
	} `json:"errors"`
}

// scan reads the dependency manifests of dir, then runs Semgrep over it and
// emits its matches.
func (c *Collector) scan(ctx context.Context, dir, name, rulesDir string, emit collector.Emitter) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("repository %s: %w", name, err)
	}
	defer root.Close() //nolint:errcheck // read-only handle
	commit := c.head(ctx, dir)
	if err := c.dependencies(ctx, root, name, commit, emit); err != nil {
		return fmt.Errorf("repository %s: %w", name, err)
	}
	rep, err := c.semgrep(ctx, dir, rulesDir)
	if err != nil {
		return fmt.Errorf("repository %s: %w", name, err)
	}

	for _, e := range rep.Errors {
		msg := cmp.Or(e.Message, fmt.Sprint(e.Type))
		emit.Error(model.ScanError{
			Source: Name, Subject: model.SubjectRef{Repo: name, Path: filepath.ToSlash(e.Path)}, At: c.now(),
			// Semgrep may quote the source it could not parse.
			Message: "semgrep: " + c.redactor.redact(msg),
		})
	}

	files := map[string]*file{}
	slices.SortStableFunc(rep.Results, func(a, b report1) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Start.Line, b.Start.Line), cmp.Compare(a.CheckID, b.CheckID))
	})
	for _, r := range rep.Results {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := filepath.ToSlash(filepath.Clean(r.Path))
		subject := model.SubjectRef{Repo: name, Path: p, Line: r.Start.Line}
		if !filepath.IsLocal(r.Path) || r.Start.Line < 1 {
			emit.Error(model.ScanError{Source: Name, Subject: subject, At: c.now(), Message: "semgrep reported a match outside the repository"})
			continue
		}
		f, ok := files[p]
		if !ok {
			f = c.read(ctx, root, dir, p, commit != "")
			files[p] = f
			if f.err != nil {
				emit.Error(model.ScanError{Source: Name, Subject: model.SubjectRef{Repo: name, Path: p}, At: c.now(), Message: f.err.Error()})
			}
		}
		id := r.CheckID
		if i := strings.LastIndex(id, rulePrefix); i > 0 {
			id = id[i:]
		}
		m := payload.CodeMatch{
			Repo: name, Commit: commit, Path: p, Line: r.Start.Line, EndLine: max(r.End.Line, r.Start.Line),
			RuleID:          id,
			AlgorithmHint:   r.Extra.Metadata.Algorithm,
			PurposeHint:     r.Extra.Metadata.Purpose,
			FindingRuleHint: r.Extra.Metadata.Rule,
			Snippet:         c.snippet(f.lines, r.Start.Line, r.End.Line),
			Language:        language(id, p),
			FileMTime:       f.mtime,
			LowConfidence:   c.low.match(p),
		}
		body, err := json.Marshal(m)
		if err != nil {
			return fmt.Errorf("repository %s: %w", name, err)
		}
		emit.Observation(model.Observation{
			Source: Name, ObservedAt: c.now(), Subject: subject,
			Kind: model.ObsCodeMatch, PayloadVersion: payload.CodeMatchVersion, Payload: body,
		})
	}
	return nil
}

// report1 is one result of a report.
type report1 struct {
	CheckID string `json:"check_id"`
	Path    string `json:"path"`
	Start   struct {
		Line int `json:"line"`
	} `json:"start"`
	End struct {
		Line int `json:"line"`
	} `json:"end"`
	Extra struct {
		Metadata struct {
			Algorithm string `json:"algorithm"`
			Purpose   string `json:"purpose"`
			Rule      string `json:"cryptomap_rule"`
		} `json:"metadata"`
	} `json:"extra"`
}

// semgrep runs the rule pack over dir. Semgrep's ignore files are switched
// off: test and vendored code is scanned and marked low confidence instead.
func (c *Collector) semgrep(ctx context.Context, dir, rulesDir string) (*report, error) {
	rulesDir, err := filepath.Abs(rulesDir)
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithTimeout(ctx, c.cfg.SemgrepTimeout)
	defer cancel()
	args := []string{
		"scan", "--config", rulesDir, "--json", "--metrics=off", "--quiet", "--disable-version-check",
		"--x-ignore-semgrepignore-files", "--jobs", strconv.Itoa(c.cfg.SemgrepJobs),
	}
	if c.cfg.SemgrepMaxMemoryMB > 0 {
		args = append(args, "--max-memory", strconv.Itoa(c.cfg.SemgrepMaxMemoryMB))
	}
	out, err := c.run(runCtx, dir, append(baseEnv(), "SEMGREP_SEND_METRICS=off"), c.cfg.SemgrepBin, append(args, ".")...)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.Is(err, context.DeadlineExceeded):
		return nil, fmt.Errorf("semgrep timed out after %s (CRYPTOMAP_SEMGREP_TIMEOUT)", c.cfg.SemgrepTimeout)
	case err != nil:
		return nil, fmt.Errorf("semgrep: %w", err)
	}
	var rep report
	if err := json.Unmarshal(out, &rep); err != nil {
		return nil, fmt.Errorf("semgrep output: %w", err)
	}
	return &rep, nil
}

// file is what the collector reads of one matched file.
type file struct {
	lines []string
	mtime *time.Time
	err   error
}

// read loads the lines of a file through root, so a symlink cannot lead
// outside the repository, and finds when it last changed.
func (c *Collector) read(ctx context.Context, root *os.Root, dir, p string, git bool) *file {
	f := &file{}
	h, err := root.Open(filepath.FromSlash(p))
	if err != nil {
		f.err = fmt.Errorf("snippet: %w", err)
		return f
	}
	defer h.Close() //nolint:errcheck // read-only handle
	if git {
		if t, err := c.lastCommitTime(ctx, dir, p); err == nil {
			f.mtime = &t
		}
	} else if st, err := h.Stat(); err == nil {
		t := st.ModTime().UTC().Truncate(time.Second)
		f.mtime = &t
	}
	r := bufio.NewReader(h)
	for {
		line, err := r.ReadString('\n')
		if line != "" {
			f.lines = append(f.lines, strings.TrimRight(line, "\r\n"))
		}
		if err != nil {
			break
		}
	}
	return f
}

// snippet is the first lines of a match, cut to size and redacted.
func (c *Collector) snippet(lines []string, start, end int) string {
	if start > len(lines) {
		return ""
	}
	end = min(max(end, start), start+c.cfg.SnippetMaxLines-1, len(lines))
	// Redact whole lines, then cut: a cut first could leave the start of a
	// secret too short to be recognised.
	out := strings.Split(c.redactor.redact(strings.Join(lines[start-1:end], "\n")), "\n")
	for i, l := range out {
		if len(l) > c.cfg.SnippetMaxLineBytes {
			out[i] = strings.ToValidUTF8(l[:c.cfg.SnippetMaxLineBytes], "") + "…"
		}
	}
	return strings.Join(out, "\n")
}

// language names what a match is written in, from the rule file its rule
// lives in: "cryptomap.<file>.<rule>".
func language(ruleID, p string) string {
	rest, ok := strings.CutPrefix(ruleID, rulePrefix)
	if !ok {
		return ""
	}
	pack, rule, _ := strings.Cut(rest, ".")
	switch pack {
	case "js":
		switch path.Ext(p) {
		case ".ts", ".tsx", ".mts", ".cts":
			return "typescript"
		}
		return "javascript"
	case "config":
		// Config rules are named after the format: nginx-..., sshd-..., terraform-...
		format, _, _ := strings.Cut(rule, "-")
		return format
	}
	return pack
}
