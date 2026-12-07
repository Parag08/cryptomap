package discover_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/internal/collector/external/discover"
	"github.com/Parag08/cryptomap/internal/collector/external/dns"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

type fakeCT struct {
	names []string
	err   error
}

func (f fakeCT) Names(context.Context, string) ([]string, error) { return f.names, f.err }

type fakeDNS map[string]dns.Resolution // a name absent from it does not exist

var errResolver = errors.New("resolver 192.0.2.53:53: i/o timeout")

func (f fakeDNS) Resolve(_ context.Context, name string) (dns.Resolution, error) {
	r, ok := f[name]
	switch {
	case !ok:
		return dns.Resolution{}, fmt.Errorf("resolve %s: %w", name, dns.ErrNotFound)
	case len(r.Addresses) == 0:
		return dns.Resolution{}, errResolver
	}
	r.Name = name
	return r, nil
}

func now() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }

func TestDiscover(t *testing.T) {
	ct := fakeCT{names: []string{
		"www.example.com", "*.example.com", "WWW.example.com", "gone.example.com", "shop.example.com",
		"flaky.example.com", "evil.test", "admin@example.com",
	}}
	resolver := fakeDNS{
		"example.com":       {Addresses: []string{"192.0.2.1"}},
		"www.example.com":   {Addresses: []string{"192.0.2.2"}},
		"shop.example.com":  {CNAMEs: []string{"lb.example.net"}, Addresses: []string{"192.0.2.3"}},
		"flaky.example.com": {}, // the resolver fails
	}
	d, err := discover.NewWith(ct, resolver, 4, 100, now)
	if err != nil {
		t.Fatal(err)
	}
	res, err := d.Discover(context.Background(), "example.com")
	hosts, obs, errs := res.Hosts, res.Observations, res.Errors
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com", "shop.example.com", "www.example.com"}; !reflect.DeepEqual(hosts, want) {
		t.Errorf("hosts %v, want %v", hosts, want)
	}
	// gone.example.com is dropped silently; a resolver failure is reported.
	if len(errs) != 1 || errs[0].Source != dns.Name || errs[0].Subject.Host != "flaky.example.com" ||
		!strings.Contains(errs[0].Message, "i/o timeout") || !errs[0].At.Equal(now()) {
		t.Errorf("errors %+v", errs)
	}
	if len(obs) != 3 {
		t.Fatalf("%d observations, want 3", len(obs))
	}
	o := obs[1]
	var p payload.DNSResolution
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if o.Source != dns.Name || o.Kind != model.ObsDNSResolution || o.PayloadVersion != payload.DNSResolutionVersion ||
		o.Subject.Host != "shop.example.com" || !o.ObservedAt.Equal(now()) ||
		!reflect.DeepEqual(p, payload.DNSResolution{Name: "shop.example.com", CNAMEs: []string{"lb.example.net"}, Addresses: []string{"192.0.2.3"}}) {
		t.Errorf("observation %+v, payload %+v", o, p)
	}
}

// The CT log being down does not stop the scan: the root is still scanned,
// even when it does not resolve through the configured resolvers.
func TestDiscoverWithoutCTLog(t *testing.T) {
	d, err := discover.NewWith(fakeCT{err: errors.New("the log answered 502 Bad Gateway")}, fakeDNS{}, 1, 10, now)
	if err != nil {
		t.Fatal(err)
	}
	res, err := d.Discover(context.Background(), "example.com")
	hosts, obs, errs := res.Hosts, res.Observations, res.Errors
	if err != nil || !reflect.DeepEqual(hosts, []string{"example.com"}) || len(obs) != 0 {
		t.Errorf("hosts %v, observations %d, %v", hosts, len(obs), err)
	}
	if len(errs) != 1 || errs[0].Source != "external.ctlog" || !strings.Contains(errs[0].Message, "502") {
		t.Errorf("errors %+v", errs)
	}
}

func TestDiscoverCapsHosts(t *testing.T) {
	resolver := fakeDNS{"example.com": {Addresses: []string{"192.0.2.1"}}}
	var names []string
	for _, n := range []string{"d", "c", "b", "a"} {
		names = append(names, n+".example.com", "dead-"+n+".example.com") // dead names do not count
		resolver[n+".example.com"] = dns.Resolution{Addresses: []string{"192.0.2.2"}}
	}
	d, err := discover.NewWith(fakeCT{names: names}, resolver, 2, 3, now)
	if err != nil {
		t.Fatal(err)
	}
	res, err := d.Discover(context.Background(), "example.com")
	all := []string{"example.com", "a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	// The hosts left out are still reported as found.
	if err != nil || !reflect.DeepEqual(res.Hosts, all) || !reflect.DeepEqual(res.Scan, all[:3]) || len(res.Observations) != 5 {
		t.Errorf("found %v, to scan %v, %v", res.Hosts, res.Scan, err)
	}
	errs := res.Errors
	if len(errs) != 1 || !strings.Contains(errs[0].Message, "5 hosts found, only the first 3") ||
		!strings.Contains(errs[0].Message, "CRYPTOMAP_SCAN_MAX_HOSTS") {
		t.Errorf("errors %+v", errs)
	}
}

func TestDiscoverCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, ct := range map[string]fakeCT{"during the CT lookup": {err: context.Canceled}, "during resolution": {names: []string{"a.example.com"}}} {
		d, err := discover.NewWith(ct, fakeDNS{}, 1, 10, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Discover(ctx, "example.com"); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: got %v, want context.Canceled", name, err)
		}
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	if _, err := discover.NewWith(fakeCT{}, fakeDNS{}, 0, 10, now); err == nil {
		t.Error("zero concurrency: want an error")
	}
	if _, err := discover.NewWith(fakeCT{}, fakeDNS{}, 1, 0, now); err == nil {
		t.Error("zero host cap: want an error")
	}
	good := config.Scan{
		CTLogURL: "https://crt.sh/", CTLogTimeout: config.Duration(time.Second), CTLogBackoff: config.Duration(time.Second), CTLogMaxBytes: 1,
		DNSResolvers: []string{"192.0.2.53:53"}, Timeout: config.Duration(time.Second), Concurrency: 1, MaxHosts: 1,
	}
	if _, err := discover.New(good); err != nil {
		t.Errorf("good config: %v", err)
	}
	for name, change := range map[string]func(*config.Scan){
		"CT URL":   func(c *config.Scan) { c.CTLogURL = "" },
		"resolver": func(c *config.Scan) { c.DNSResolvers = nil },
		"cap":      func(c *config.Scan) { c.MaxHosts = 0 },
	} {
		c := good
		change(&c)
		if _, err := discover.New(c); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
