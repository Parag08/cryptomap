package code

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	// githubPageSize is the largest page the GitHub API serves.
	githubPageSize = 100
	// maxAPIBody bounds one answer of the GitHub API.
	maxAPIBody = 16 << 20
)

// githubName is an organization or repository name on GitHub.
var githubName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// githubRef splits "host/org" or "host/org/repo" when host is the configured
// GitHub host. ok is false for anything else, which is then a local path.
func (c *Collector) githubRef(ref string) (org, repo string, ok bool, err error) {
	rest, found := strings.CutPrefix(ref, c.host+"/")
	if !found {
		return "", "", false, nil
	}
	parts := strings.Split(strings.TrimSuffix(strings.Trim(rest, "/"), ".git"), "/")
	for _, p := range parts {
		if !githubName.MatchString(p) || p == "." || p == ".." {
			return "", "", true, fmt.Errorf("%q is not %s/org or %s/org/repo", ref, c.host, c.host)
		}
	}
	switch len(parts) {
	case 1:
		return parts[0], "", true, nil
	case 2:
		return parts[0], parts[1], true, nil
	}
	return "", "", true, fmt.Errorf("%q is not %s/org or %s/org/repo", ref, c.host, c.host)
}

// listRepos returns the names of the repositories of org the token can see.
func (c *Collector) listRepos(ctx context.Context, org string) ([]string, error) {
	var names []string
	for page := 1; ; page++ {
		u := strings.TrimSuffix(c.cfg.GitHubAPIURL, "/") + "/orgs/" + url.PathEscape(org) + "/repos?per_page=" +
			strconv.Itoa(githubPageSize) + "&page=" + strconv.Itoa(page)
		batch, err := c.reposPage(ctx, u)
		if err != nil {
			return nil, fmt.Errorf("list the repositories of %s: %w", org, err)
		}
		for _, r := range batch {
			if !githubName.MatchString(r.Name) || r.Name == "." || r.Name == ".." {
				return nil, fmt.Errorf("list the repositories of %s: unexpected repository name %q", org, r.Name)
			}
			names = append(names, r.Name)
		}
		if len(batch) < githubPageSize {
			return names, nil
		}
	}
}

type githubRepo struct {
	Name string `json:"name"`
}

func (c *Collector) reposPage(ctx context.Context, u string) ([]githubRepo, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.GitHubAPITimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if token := c.cfg.GitHubToken.Reveal(); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // nothing to do about a failed close of a read body
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIBody+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	if len(body) > maxAPIBody {
		return nil, fmt.Errorf("GitHub answered more than %d bytes", maxAPIBody)
	}
	var repos []githubRepo
	if err := json.Unmarshal(body, &repos); err != nil {
		return nil, fmt.Errorf("GitHub answer: %w", err)
	}
	return repos, nil
}
