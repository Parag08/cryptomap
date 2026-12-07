package code

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// passedEnv is the environment a subprocess inherits. Everything else,
// Cryptomap's own secrets included, stays behind.
var passedEnv = []string{
	"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR",
}

func baseEnv() []string {
	var env []string
	for _, k := range passedEnv {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// killGrace is how long a killed subprocess gets to release its output before
// it is abandoned.
const killGrace = 5 * time.Second

// maxStderr bounds the subprocess output quoted in an error.
const maxStderr = 2000

// run executes a subprocess in dir and returns its standard output. The error
// of a failed run quotes the end of its standard error, redacted: Semgrep and
// git may quote what they read.
func (c *Collector) run(ctx context.Context, dir string, env []string, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // the binaries are the operator's configuration, the arguments are built here
	cmd.Dir = dir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	ownGroup(cmd)
	cmd.WaitDelay = killGrace
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > maxStderr {
			msg = msg[len(msg)-maxStderr:]
		}
		if msg == "" {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %s", err, c.redactor.redact(msg))
	}
	return stdout.Bytes(), nil
}

// gitEnv is the environment of every git call: never prompt, never fetch
// large files.
func gitEnv() []string {
	return append(baseEnv(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1")
}

// clone makes a shallow clone of the default branch of cloneURL in dir. The
// token travels in git's environment, so it is in no argument list and in no
// file of the clone, and git sends it to the GitHub host only. Credential
// helpers of the machine's git configuration are switched off: a clone reads
// with the token it is given, or with none.
func (c *Collector) clone(ctx context.Context, cloneURL, dir, token string) error {
	runCtx, cancel := context.WithTimeout(ctx, c.cfg.CloneTimeout)
	defer cancel()
	// An empty credential.helper clears the helpers of the machine's config.
	env := append(gitEnv(), "GIT_CONFIG_KEY_0=credential.helper", "GIT_CONFIG_VALUE_0=")
	if token != "" {
		auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
		env = append(env,
			"GIT_CONFIG_COUNT=2",
			"GIT_CONFIG_KEY_1=http."+strings.TrimSuffix(c.cfg.GitHubURL, "/")+"/.extraHeader",
			"GIT_CONFIG_VALUE_1=Authorization: Basic "+auth,
		)
	} else {
		env = append(env, "GIT_CONFIG_COUNT=1")
	}
	_, err := c.run(runCtx, "", env, c.cfg.GitBin, "clone", "--depth", "1", "--single-branch", "--no-tags", "--quiet", "--", cloneURL, dir)
	if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("clone timed out after %s (CRYPTOMAP_CODE_CLONE_TIMEOUT)", c.cfg.CloneTimeout)
	}
	return err
}

// head is the commit checked out in dir, or "" when dir is not a git
// repository (or git refuses to read it).
func (c *Collector) head(ctx context.Context, dir string) string {
	out, err := c.run(ctx, dir, gitEnv(), c.cfg.GitBin, "rev-parse", "--verify", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// lastCommitTime is the time of the last commit that touched path.
func (c *Collector) lastCommitTime(ctx context.Context, dir, path string) (time.Time, error) {
	out, err := c.run(ctx, dir, gitEnv(), c.cfg.GitBin, "log", "-1", "--format=%ct", "--", path)
	if err != nil {
		return time.Time{}, err
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("no commit touches %s", path)
	}
	return time.Unix(sec, 0).UTC(), nil
}

// originName is the "host/org/repo" name of the origin remote of dir, or "".
func (c *Collector) originName(ctx context.Context, dir string) string {
	out, err := c.run(ctx, dir, gitEnv(), c.cfg.GitBin, "remote", "get-url", "origin")
	if err != nil {
		return ""
	}
	return remoteName(strings.TrimSpace(string(out)))
}

// remoteName turns a remote URL into "host/org/repo". Credentials in the URL
// are dropped.
func remoteName(remote string) string {
	var host, path string
	if u, err := url.Parse(remote); err == nil && u.Host != "" {
		host, path = u.Hostname(), u.Path
	} else if at, colon := strings.Index(remote, "@"), strings.Index(remote, ":"); colon > at && !strings.Contains(remote, "://") {
		// The scp form, git@host:org/repo.git.
		host, path = remote[at+1:colon], remote[colon+1:]
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	if host == "" || path == "" {
		return ""
	}
	return host + "/" + path
}
