package dns_test

import (
	"context"
	"errors"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/Parag08/cryptomap/internal/collector/external/dns"
	"github.com/Parag08/cryptomap/internal/config"
)

// serve starts a DNS server on a free local port, over UDP and TCP, and
// returns its address.
func serve(t *testing.T, h mdns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*mdns.Server{{PacketConn: pc, Handler: h}, {Listener: ln, Handler: h}} {
		started := make(chan struct{})
		s.NotifyStartedFunc = func() { close(started) }
		go func() { _ = s.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	return pc.LocalAddr().String()
}

func rr(t *testing.T, s string) mdns.RR {
	t.Helper()
	r, err := mdns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// zone answers from fixed records; a name absent from it is NXDOMAIN.
func zone(t *testing.T, records map[string][]string) mdns.HandlerFunc {
	return func(w mdns.ResponseWriter, q *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(q)
		lines, ok := records[q.Question[0].Name]
		if !ok {
			m.Rcode = mdns.RcodeNameError
		}
		for _, line := range lines {
			r := rr(t, line)
			if t := r.Header().Rrtype; t == mdns.TypeCNAME || t == q.Question[0].Qtype {
				m.Answer = append(m.Answer, r)
			}
		}
		_ = w.WriteMsg(m)
	}
}

func resolver(t *testing.T, servers ...string) *dns.Resolver {
	t.Helper()
	r, err := dns.New(config.Scan{DNSResolvers: servers, Timeout: config.Duration(500 * time.Millisecond)})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestResolve(t *testing.T) {
	addr := serve(t, zone(t, map[string][]string{
		"www.example.com.": {"www.example.com. 60 IN A 192.0.2.2", "www.example.com. 60 IN A 192.0.2.1", "www.example.com. 60 IN AAAA 2001:db8::1"},
		"shop.example.com.": {
			"shop.example.com. 60 IN CNAME Edge.Example.net.", "edge.example.net. 60 IN CNAME lb-1.elb.example.",
			"lb-1.elb.example. 60 IN A 192.0.2.9", "other.example. 60 IN A 192.0.2.99",
		},
		"loop.example.com.":  {"loop.example.com. 60 IN CNAME loop2.example.com.", "loop2.example.com. 60 IN CNAME loop.example.com."},
		"empty.example.com.": {"empty.example.com. 60 IN TXT \"no address\""},
	}))
	r := resolver(t, addr)
	tests := []struct {
		name string
		want dns.Resolution
	}{
		{"www.example.com", dns.Resolution{Name: "www.example.com", Addresses: []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"}}},
		{"shop.example.com", dns.Resolution{
			Name: "shop.example.com", CNAMEs: []string{"edge.example.net", "lb-1.elb.example"}, Addresses: []string{"192.0.2.9"},
		}},
	}
	for _, tc := range tests {
		got, err := r.Resolve(context.Background(), tc.name)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, %v\nwant %+v", tc.name, got, err, tc.want)
		}
	}
	for _, name := range []string{"gone.example.com", "empty.example.com", "loop.example.com"} {
		if _, err := r.Resolve(context.Background(), name); !errors.Is(err, dns.ErrNotFound) {
			t.Errorf("%s: got %v, want ErrNotFound", name, err)
		}
	}
}

func TestResolveFallsBackToTheNextResolver(t *testing.T) {
	var failed atomic.Int32
	broken := serve(t, func(w mdns.ResponseWriter, q *mdns.Msg) {
		failed.Add(1)
		m := new(mdns.Msg)
		m.SetRcode(q, mdns.RcodeServerFailure)
		_ = w.WriteMsg(m)
	})
	silent := serve(t, func(mdns.ResponseWriter, *mdns.Msg) {})
	good := serve(t, zone(t, map[string][]string{"a.example.com.": {"a.example.com. 60 IN A 192.0.2.1"}}))

	got, err := resolver(t, broken, silent, good).Resolve(context.Background(), "a.example.com")
	if err != nil || !reflect.DeepEqual(got.Addresses, []string{"192.0.2.1"}) || failed.Load() == 0 {
		t.Errorf("got %+v, %v after %d failed answers", got, err, failed.Load())
	}
	// When every resolver fails the name is not reported as missing.
	_, err = resolver(t, broken, silent).Resolve(context.Background(), "a.example.com")
	if err == nil || errors.Is(err, dns.ErrNotFound) || !strings.Contains(err.Error(), "resolver "+silent) {
		t.Errorf("got %v, want the last resolver's failure", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := resolver(t, good).Resolve(ctx, "a.example.com"); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
}

// A resolver that fails for one address family does not hide the addresses of
// the other; when no family has an address the failure is reported.
func TestResolveKeepsOneFamilyWhenTheOtherFails(t *testing.T) {
	addr := serve(t, func(w mdns.ResponseWriter, q *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(q)
		switch {
		case q.Question[0].Qtype == mdns.TypeAAAA:
			m.Rcode = mdns.RcodeServerFailure
		case q.Question[0].Name == "v4.example.com.":
			m.Answer = append(m.Answer, rr(t, "v4.example.com. 60 IN A 192.0.2.4"))
		}
		_ = w.WriteMsg(m)
	})
	got, err := resolver(t, addr).Resolve(context.Background(), "v4.example.com")
	if err != nil || !reflect.DeepEqual(got.Addresses, []string{"192.0.2.4"}) {
		t.Errorf("got %+v, %v", got, err)
	}
	_, err = resolver(t, addr).Resolve(context.Background(), "none.example.com")
	if err == nil || errors.Is(err, dns.ErrNotFound) || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Errorf("got %v, want the AAAA failure", err)
	}
}

// A resolver that answers with an alias only is asked for its target.
func TestResolveFollowsAliasesAcrossQueries(t *testing.T) {
	addr := serve(t, func(w mdns.ResponseWriter, q *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(q)
		for _, line := range map[string][]string{
			"shop.example.com.":     {"shop.example.com. 60 IN CNAME edge.example.net."},
			"edge.example.net.":     {"edge.example.net. 60 IN CNAME lb.example.org."},
			"lb.example.org.":       {"lb.example.org. 60 IN A 192.0.2.9", "lb.example.org. 60 IN AAAA 2001:db8::9"},
			"dangling.example.com.": {"dangling.example.com. 60 IN CNAME gone.example.net."},
			"loop.example.com.":     {"loop.example.com. 60 IN CNAME loop2.example.com."},
			"loop2.example.com.":    {"loop2.example.com. 60 IN CNAME loop.example.com."},
		}[q.Question[0].Name] {
			if r := rr(t, line); r.Header().Rrtype == mdns.TypeCNAME || r.Header().Rrtype == q.Question[0].Qtype {
				m.Answer = append(m.Answer, r)
			}
		}
		_ = w.WriteMsg(m)
	})
	got, err := resolver(t, addr).Resolve(context.Background(), "shop.example.com")
	want := dns.Resolution{
		Name: "shop.example.com", CNAMEs: []string{"edge.example.net", "lb.example.org"}, Addresses: []string{"192.0.2.9", "2001:db8::9"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v\nwant %+v", got, err, want)
	}
	for _, name := range []string{"dangling.example.com", "loop.example.com"} {
		if _, err := resolver(t, addr).Resolve(context.Background(), name); !errors.Is(err, dns.ErrNotFound) {
			t.Errorf("%s: got %v, want ErrNotFound", name, err)
		}
	}
}

// Zones answering differently per record type (DNS mid-change): the chain
// recorded is the one that led to the addresses.
func TestResolveIgnoresADeadEndChain(t *testing.T) {
	addr := serve(t, func(w mdns.ResponseWriter, q *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(q)
		switch name, v6 := q.Question[0].Name, q.Question[0].Qtype == mdns.TypeAAAA; {
		case name == "app.example.com." && v6:
			m.Answer = append(m.Answer, rr(t, "app.example.com. 60 IN CNAME old.example.net."), rr(t, "old.example.net. 60 IN CNAME older.example.net."))
		case name == "app.example.com.":
			m.Answer = append(m.Answer, rr(t, "app.example.com. 60 IN CNAME lb.example.net."), rr(t, "lb.example.net. 60 IN A 192.0.2.5"))
		}
		_ = w.WriteMsg(m)
	})
	got, err := resolver(t, addr).Resolve(context.Background(), "app.example.com")
	want := dns.Resolution{Name: "app.example.com", CNAMEs: []string{"lb.example.net"}, Addresses: []string{"192.0.2.5"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v\nwant %+v", got, err, want)
	}
}

// An answer too large for UDP is fetched again over TCP.
func TestResolveRetriesTruncatedAnswersOverTCP(t *testing.T) {
	addr := serve(t, func(w mdns.ResponseWriter, q *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(q)
		if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
			m.Truncated = true
		} else if q.Question[0].Qtype == mdns.TypeA {
			m.Answer = append(m.Answer, rr(t, "big.example.com. 60 IN A 192.0.2.7"))
		}
		_ = w.WriteMsg(m)
	})
	got, err := resolver(t, addr).Resolve(context.Background(), "big.example.com")
	if err != nil || !reflect.DeepEqual(got.Addresses, []string{"192.0.2.7"}) {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	for name, c := range map[string]config.Scan{
		"no resolver":   {Timeout: config.Duration(time.Second)},
		"no port":       {DNSResolvers: []string{"1.1.1.1"}, Timeout: config.Duration(time.Second)},
		"no timeout":    {DNSResolvers: []string{"1.1.1.1:53"}},
		"empty address": {DNSResolvers: []string{":53"}, Timeout: config.Duration(time.Second)},
	} {
		if _, err := dns.New(c); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestMX(t *testing.T) {
	addr := serve(t, zone(t, map[string][]string{
		"example.com.": {
			"example.com. 60 IN MX 20 Backup.example.com.", "example.com. 60 IN MX 10 mail.example.com.",
			"example.com. 60 IN MX 30 mail.example.com.",
		},
		"null.example.com.":   {"null.example.com. 60 IN MX 0 ."},
		"nomail.example.com.": {"nomail.example.com. 60 IN A 192.0.2.1"},
	}))
	r := resolver(t, addr)
	for domain, want := range map[string][]string{
		"example.com":         {"mail.example.com", "backup.example.com"},
		"null.example.com":    nil,
		"nomail.example.com":  nil,
		"missing.example.com": nil,
	} {
		got, err := r.MX(context.Background(), domain)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: got %v (%v), want %v", domain, got, err, want)
		}
	}
	broken := serve(t, func(w mdns.ResponseWriter, q *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetRcode(q, mdns.RcodeServerFailure)
		_ = w.WriteMsg(m)
	})
	if _, err := resolver(t, broken).MX(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Errorf("failing resolver: got %v", err)
	}
}

func TestTXT(t *testing.T) {
	long := strings.Repeat("a", 40) // one record split into two strings
	addr := serve(t, zone(t, map[string][]string{
		"example.com.": {
			`example.com. 60 IN TXT "v=spf1 -all"`, `example.com. 60 IN TXT "cryptomap-verify=abc"`,
			`example.com. 60 IN TXT "` + long + `" "` + long + `"`,
		},
		"notxt.example.com.": {"notxt.example.com. 60 IN A 192.0.2.1"},
	}))
	r := resolver(t, addr)
	for name, want := range map[string][]string{
		"example.com":         {"v=spf1 -all", "cryptomap-verify=abc", long + long},
		"notxt.example.com":   nil,
		"missing.example.com": nil,
	} {
		got, err := r.TXT(context.Background(), name)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: got %v (%v), want %v", name, got, err, want)
		}
	}
	broken := serve(t, func(w mdns.ResponseWriter, q *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetRcode(q, mdns.RcodeServerFailure)
		_ = w.WriteMsg(m)
	})
	if _, err := resolver(t, broken).TXT(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Errorf("failing resolver: got %v", err)
	}
}
