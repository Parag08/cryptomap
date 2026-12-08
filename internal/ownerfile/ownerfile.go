// Package ownerfile reads the file a host serves to prove who owns it.
//
// The host name comes from a user of the server, so the request is narrow on
// purpose: HTTPS with a certificate valid for the name, on port 443, to a
// public address only, without following a redirect, and with a bound on the
// time and on the bytes read.
package ownerfile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// ErrRefused is returned for a host the file is not read from, or an answer
// that is not the file.
var ErrRefused = errors.New("ownership file not read")

// Fetcher reads ownership files.
type Fetcher struct {
	path     string
	maxBytes int64
	client   *http.Client
}

// Option changes a Fetcher; the defaults are the ones for production.
type Option func(*options)

type options struct {
	roots *x509.CertPool
	local string
}

// WithRoots trusts these certificate authorities in place of the system's.
func WithRoots(pool *x509.CertPool) Option { return func(o *options) { o.roots = pool } }

// WithLocalTarget connects every request to this address, whatever the host
// name, and allows it to be private. It is for tests against a local server
// and must not be used by a server.
func WithLocalTarget(address string) Option { return func(o *options) { o.local = address } }

// New returns a Fetcher of the file at path (it starts with "/").
func New(path string, timeout time.Duration, maxBytes int, opts ...Option) (*Fetcher, error) {
	if !strings.HasPrefix(path, "/") || timeout <= 0 || maxBytes <= 0 {
		return nil, fmt.Errorf("ownership file fetcher: path %q, timeout %s and size %d must be a path and positive", path, timeout, maxBytes)
	}
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	dialer := &net.Dialer{Timeout: timeout}
	if o.local == "" {
		// Checked on the address actually connected to, after resolution, so
		// a name that resolves to a private address is refused too.
		dialer.Control = func(_, address string, _ syscall.RawConn) error { return public(address) }
	}
	transport := &http.Transport{
		Proxy: nil, // a proxy would make the request from somewhere else
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if o.local != "" {
				address = o.local
			}
			return dialer.DialContext(ctx, network, address)
		},
		TLSClientConfig:        &tls.Config{RootCAs: o.roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &Fetcher{
		path: path, maxBytes: int64(maxBytes),
		client: &http.Client{
			Transport: transport, Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// public refuses an address that is not a public unicast one.
func public(address string) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: address %q: %w", ErrRefused, address, err)
	}
	ip := ap.Addr().Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip) {
		return fmt.Errorf("%w: %s is not a public address", ErrRefused, ip)
	}
	return nil
}

// cgnat is the shared address space of RFC 6598, which is not public either.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// OwnershipFile returns the body of the file host serves. An answer other
// than 200, a redirect among them, and a body over the size limit are
// ErrRefused.
func (f *Fetcher) OwnershipFile(ctx context.Context, host string) (string, error) {
	if host == "" || strings.ContainsAny(host, "/:@?# ") {
		return "", fmt.Errorf("%w: %q is not a host name", ErrRefused, host)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", fmt.Errorf("%w: %q is an address, not a host name", ErrRefused, host)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+f.path, nil)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrRefused, err)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("read https://%s%s: %w", host, f.path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: https://%s%s answered %d", ErrRefused, host, f.path, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBytes+1))
	if err != nil {
		return "", fmt.Errorf("read https://%s%s: %w", host, f.path, err)
	}
	if int64(len(body)) > f.maxBytes {
		return "", fmt.Errorf("%w: https://%s%s is longer than %d bytes", ErrRefused, host, f.path, f.maxBytes)
	}
	return string(body), nil
}
