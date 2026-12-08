// Package dns resolves host names through the configured resolvers and
// records the CNAME chain, which later links an endpoint to the load balancer
// in front of it.
package dns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/Parag08/cryptomap/internal/config"
)

// Name is the source of DNS observations and scan errors.
const Name = "external.dns"

// ErrNotFound means the name does not exist or has no address.
var ErrNotFound = errors.New("no such host")

// Resolution is what a name resolves to.
type Resolution struct {
	Name      string
	CNAMEs    []string // the chain, in order; empty when the name has addresses itself
	Addresses []string // IPv4 and IPv6, sorted
}

// Resolver asks the configured resolvers, in order, moving to the next when
// one does not answer or fails.
type Resolver struct {
	servers []string
	timeout time.Duration
}

// New builds a resolver from the scan configuration.
func New(cfg config.Scan) (*Resolver, error) {
	if len(cfg.DNSResolvers) == 0 || cfg.Timeout <= 0 {
		return nil, errors.New("CRYPTOMAP_DNS_RESOLVERS must list a resolver and CRYPTOMAP_SCAN_TIMEOUT be positive")
	}
	for _, s := range cfg.DNSResolvers {
		if host, port, err := net.SplitHostPort(s); err != nil || host == "" || port == "" {
			return nil, fmt.Errorf("CRYPTOMAP_DNS_RESOLVERS: %q is not host:port", s)
		}
	}
	return &Resolver{servers: cfg.DNSResolvers, timeout: time.Duration(cfg.Timeout)}, nil
}

// Resolve looks up the A and AAAA records of name.
func (r *Resolver) Resolve(ctx context.Context, name string) (Resolution, error) {
	res := Resolution{Name: name}
	var failed error
	for _, qtype := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
		chain, addrs, err := r.lookup(ctx, name, qtype)
		if ctx.Err() != nil {
			return Resolution{}, fmt.Errorf("resolve %s: %w", name, ctx.Err())
		}
		// One address family failing does not hide the other's addresses.
		if err != nil && !errors.Is(err, ErrNotFound) {
			failed = err
		}
		// A chain that led to no address is not the one the addresses came from.
		if len(addrs) > 0 && len(chain) > len(res.CNAMEs) {
			res.CNAMEs = chain
		}
		res.Addresses = append(res.Addresses, addrs...)
	}
	switch {
	case len(res.Addresses) > 0:
	case failed != nil:
		return Resolution{}, fmt.Errorf("resolve %s: %w", name, failed)
	default:
		return Resolution{}, fmt.Errorf("resolve %s: %w", name, ErrNotFound)
	}
	slices.Sort(res.Addresses)
	res.Addresses = slices.Compact(res.Addresses)
	return res, nil
}

// maxCNAMEQueries bounds the queries for one name and record type when the
// resolver answers with an alias and leaves its target to be asked for. It
// is a loop guard, the same order as the limit recursive resolvers apply.
const maxCNAMEQueries = 8

// lookup returns the CNAME chain from name and the addresses at its end. A
// recursive resolver answers with both; one that returns only the alias is
// asked again for the target.
func (r *Resolver) lookup(ctx context.Context, name string, qtype uint16) (chain, addrs []string, err error) {
	at := name
	for range maxCNAMEQueries {
		answer, err := r.query(ctx, at, qtype)
		if err != nil {
			return chain, nil, err
		}
		step, addrs := follow(at, answer)
		chain = append(chain, step...)
		if len(addrs) > 0 || len(step) == 0 {
			return chain, addrs, nil
		}
		at = step[len(step)-1]
	}
	return chain, nil, ErrNotFound
}

// query returns the answer section, ErrNotFound for NXDOMAIN, or the last
// resolver's failure.
func (r *Resolver) query(ctx context.Context, name string, qtype uint16) ([]mdns.RR, error) {
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(name), qtype)
	var last error
	for _, server := range r.servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		in, err := r.exchange(ctx, m, server)
		switch {
		case err != nil:
			last = fmt.Errorf("resolver %s: %w", server, err)
		case in.Rcode == mdns.RcodeNameError:
			return nil, ErrNotFound
		case in.Rcode != mdns.RcodeSuccess:
			last = fmt.Errorf("resolver %s answered %s", server, mdns.RcodeToString[in.Rcode])
		default:
			return in.Answer, nil
		}
	}
	return nil, last
}

// exchange asks over UDP and again over TCP when the answer was truncated.
func (r *Resolver) exchange(ctx context.Context, m *mdns.Msg, server string) (*mdns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	in, _, err := (&mdns.Client{Net: "udp", Timeout: r.timeout}).ExchangeContext(ctx, m, server)
	if err == nil && in.Truncated {
		in, _, err = (&mdns.Client{Net: "tcp", Timeout: r.timeout}).ExchangeContext(ctx, m, server)
	}
	return in, err
}

// follow walks the CNAME records of an answer from name and returns the chain
// and the addresses of the name it ends at.
func follow(name string, answer []mdns.RR) (chain, addrs []string) {
	canonical := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }
	cnames := map[string]string{}
	for _, rr := range answer {
		if c, ok := rr.(*mdns.CNAME); ok {
			cnames[canonical(c.Hdr.Name)] = canonical(c.Target)
		}
	}
	at := canonical(name)
	for range cnames { // bounded, so a loop in the answer ends
		next, ok := cnames[at]
		if !ok {
			break
		}
		chain = append(chain, next)
		at = next
	}
	for _, rr := range answer {
		if canonical(rr.Header().Name) != at {
			continue
		}
		switch a := rr.(type) {
		case *mdns.A:
			addrs = append(addrs, a.A.String())
		case *mdns.AAAA:
			addrs = append(addrs, a.AAAA.String())
		}
	}
	return chain, addrs
}

// TXT returns the TXT records of a name, each record's strings joined. A
// name without TXT records has none.
func (r *Resolver) TXT(ctx context.Context, name string) ([]string, error) {
	answer, err := r.query(ctx, name, mdns.TypeTXT)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("TXT of %s: %w", name, err)
	}
	var out []string
	for _, rr := range answer {
		if txt, ok := rr.(*mdns.TXT); ok {
			out = append(out, strings.Join(txt.Txt, ""))
		}
	}
	return out, nil
}

// MX returns the mail hosts of a domain, most preferred first. A domain
// without MX records, or with a null MX (RFC 7505), has none.
func (r *Resolver) MX(ctx context.Context, domain string) ([]string, error) {
	answer, err := r.query(ctx, domain, mdns.TypeMX)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("MX of %s: %w", domain, err)
	}
	var records []*mdns.MX
	for _, rr := range answer {
		if mx, ok := rr.(*mdns.MX); ok {
			records = append(records, mx)
		}
	}
	slices.SortStableFunc(records, func(a, b *mdns.MX) int { return cmp.Compare(a.Preference, b.Preference) })
	var hosts []string
	for _, mx := range records {
		host := strings.ToLower(strings.TrimSuffix(mx.Mx, "."))
		if host != "" && !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}
	}
	return hosts, nil
}
