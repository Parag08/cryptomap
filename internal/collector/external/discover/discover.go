// Package discover finds the hosts of a domain: names from certificate
// transparency, kept when they resolve. It sends nothing to the hosts
// themselves; probing them is the collectors' job.
package discover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Parag08/cryptomap/internal/collector/external/ctlog"
	"github.com/Parag08/cryptomap/internal/collector/external/dns"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

// Resolver resolves one name (dns.Resolver).
type Resolver interface {
	Resolve(ctx context.Context, name string) (dns.Resolution, error)
}

// Discoverer lists the hosts of a domain.
type Discoverer struct {
	ct          ctlog.Source
	dns         Resolver
	concurrency int
	maxHosts    int
	now         func() time.Time
}

// New builds a discoverer from the scan configuration.
func New(cfg config.Scan) (*Discoverer, error) {
	ct, err := ctlog.NewCrtSh(cfg)
	if err != nil {
		return nil, err
	}
	r, err := dns.New(cfg)
	if err != nil {
		return nil, err
	}
	return NewWith(ct, r, cfg.Concurrency, cfg.MaxHosts, time.Now)
}

// NewWith builds a discoverer from its parts.
func NewWith(ct ctlog.Source, r Resolver, concurrency, maxHosts int, now func() time.Time) (*Discoverer, error) {
	if concurrency < 1 || maxHosts < 1 {
		return nil, errors.New("CRYPTOMAP_SCAN_CONCURRENCY and CRYPTOMAP_SCAN_MAX_HOSTS must be positive")
	}
	return &Discoverer{ct: ct, dns: r, concurrency: concurrency, maxHosts: maxHosts, now: now}, nil
}

// Result is what discovery found.
type Result struct {
	Hosts        []string // every host found, root first, then sorted
	Scan         []string // the first CRYPTOMAP_SCAN_MAX_HOSTS of Hosts: those to probe
	Observations []model.Observation
	Errors       []model.ScanError
}

// Discover returns the hosts under root, a DNSResolution observation
// for each, and what went wrong. root itself is always a host, resolved or
// not, so a failing lookup shows up as a probe error instead of an empty scan.
// A name that does not exist is dropped without an error: most names in CT
// logs are of hosts long gone. Discover fails only when ctx ends.
func (d *Discoverer) Discover(ctx context.Context, root string) (Result, error) {
	var errs []model.ScanError
	names, err := d.ct.Names(ctx, root)
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		errs = append(errs, model.ScanError{Source: ctlog.Name, Subject: model.SubjectRef{Host: root}, At: d.now(), Message: err.Error()})
	}
	candidates := []string{root}
	for _, n := range ctlog.Clean(root, names) { // a Source may not have cleaned them
		if n != root {
			candidates = append(candidates, n)
		}
	}

	type result struct {
		res dns.Resolution
		err error
	}
	results := make([]result, len(candidates))
	sem := make(chan struct{}, d.concurrency)
	var wg sync.WaitGroup
	for i, name := range candidates {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				results[i].res, results[i].err = d.dns.Resolve(ctx, name)
			case <-ctx.Done():
				results[i].err = ctx.Err()
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	var (
		hosts []string
		obs   []model.Observation
	)
	for i, name := range candidates {
		r := results[i]
		if r.err != nil {
			if !errors.Is(r.err, dns.ErrNotFound) {
				errs = append(errs, model.ScanError{Source: dns.Name, Subject: model.SubjectRef{Host: name}, At: d.now(), Message: r.err.Error()})
			}
			if name == root {
				hosts = append(hosts, name)
			}
			continue
		}
		body, err := json.Marshal(payload.DNSResolution{Name: name, CNAMEs: r.res.CNAMEs, Addresses: r.res.Addresses})
		if err != nil { // unreachable: strings only
			return Result{}, fmt.Errorf("encode DNS observation for %s: %w", name, err)
		}
		hosts = append(hosts, name)
		obs = append(obs, model.Observation{
			Source: dns.Name, ObservedAt: d.now(), Subject: model.SubjectRef{Host: name},
			Kind: model.ObsDNSResolution, PayloadVersion: payload.DNSResolutionVersion, Payload: body,
		})
	}
	// The cap counts hosts that resolve; the dead names of a CT log do not use it up.
	scan := hosts
	if len(hosts) > d.maxHosts {
		errs = append(errs, model.ScanError{
			Source: ctlog.Name, Subject: model.SubjectRef{Host: root}, At: d.now(),
			Message: fmt.Sprintf("%d hosts found, only the first %d of hosts_discovered are scanned; raise CRYPTOMAP_SCAN_MAX_HOSTS or list hosts with --hosts",
				len(hosts), d.maxHosts),
		})
		scan = hosts[:d.maxHosts]
	}
	return Result{Hosts: hosts, Scan: scan, Observations: obs, Errors: errs}, nil
}
