// Package ctlog finds the host names of a domain in certificate transparency
// logs. It never connects to the domain itself.
package ctlog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Parag08/cryptomap/internal/config"
)

// Name is the source of scan errors raised by discovery through a CT log.
const Name = "external.ctlog"

// Source lists the names certificates were issued for under a domain.
type Source interface {
	// Names returns the names at or below domain, lower-case, without
	// wildcards, sorted and free of duplicates.
	Names(ctx context.Context, domain string) ([]string, error)
}

// CrtSh queries a crt.sh-compatible JSON endpoint.
type CrtSh struct {
	url       *url.URL
	userAgent string
	timeout   time.Duration // per attempt
	retries   int
	backoff   time.Duration // before the first retry; doubles each time
	maxBytes  int64
	client    *http.Client
	sleep     func(context.Context, time.Duration) error
}

// NewCrtSh builds the source from the scan configuration.
func NewCrtSh(cfg config.Scan) (*CrtSh, error) {
	u, err := url.Parse(cfg.CTLogURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		// The value is not printed: it may carry credentials.
		return nil, errors.New("CRYPTOMAP_CTLOG_URL is not an http(s) URL")
	}
	if cfg.CTLogTimeout <= 0 || cfg.CTLogRetries < 0 || cfg.CTLogBackoff <= 0 || cfg.CTLogMaxBytes < 1 {
		return nil, errors.New("CRYPTOMAP_CTLOG_TIMEOUT, CRYPTOMAP_CTLOG_BACKOFF and CRYPTOMAP_CTLOG_MAX_BYTES must be positive, CRYPTOMAP_CTLOG_RETRIES zero or more")
	}
	return &CrtSh{
		url: u, userAgent: cfg.UserAgent, timeout: time.Duration(cfg.CTLogTimeout), retries: cfg.CTLogRetries,
		backoff: time.Duration(cfg.CTLogBackoff), maxBytes: int64(cfg.CTLogMaxBytes),
		client: &http.Client{}, sleep: sleep,
	}, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// retryable marks a failure worth another attempt: the network, a timeout,
// 429 or a 5xx. crt.sh answers 502 and 503 routinely under load.
type retryable struct{ err error }

func (r retryable) Error() string { return r.err.Error() }
func (r retryable) Unwrap() error { return r.err }

// Names implements Source.
func (c *CrtSh) Names(ctx context.Context, domain string) ([]string, error) {
	var last error
	for attempt := 0; attempt <= c.retries; attempt++ {
		if attempt > 0 {
			if err := c.sleep(ctx, c.backoff<<(attempt-1)); err != nil {
				return nil, err
			}
		}
		names, err := c.fetch(ctx, domain)
		if err == nil {
			return Clean(domain, names), nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		last = err
		if !errors.As(err, &retryable{}) {
			break
		}
	}
	return nil, fmt.Errorf("certificate transparency lookup for %s: %w", domain, last)
}

func (c *CrtSh) fetch(ctx context.Context, domain string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	u := *c.url
	q := u.Query()
	q.Set("q", "%."+domain)
	q.Set("output", "json")
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // drop the URL: it repeats the domain and may hold credentials
		}
		return nil, retryable{err}
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return nil, retryable{fmt.Errorf("the log answered %s", resp.Status)}
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("the log answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBytes+1))
	if err != nil {
		return nil, retryable{err}
	}
	if int64(len(body)) > c.maxBytes {
		return nil, fmt.Errorf("the answer is larger than CRYPTOMAP_CTLOG_MAX_BYTES (%d)", c.maxBytes)
	}
	var entries []struct {
		CommonName string `json:"common_name"`
		NameValue  string `json:"name_value"` // one name per line
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("the answer is not the expected JSON: %w", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.CommonName)
		names = append(names, strings.Split(e.NameValue, "\n")...)
	}
	return names, nil
}

// Clean lower-cases names, strips a leading "*." and a trailing dot, and drops
// duplicates, names outside root and anything that is not a host name (CT
// entries also hold email addresses and free text). The result is sorted.
func Clean(root string, names []string) []string {
	root = strings.ToLower(strings.TrimSuffix(root, "."))
	var out []string
	for _, n := range names {
		n = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(n)), "*."), ".")
		if (n == root || strings.HasSuffix(n, "."+root)) && hostname(n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// hostname reports whether s is a DNS host name: letters, digits, hyphens and
// underscores in labels of 1 to 63 bytes, 253 bytes in all.
func hostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}
