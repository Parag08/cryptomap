package external_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/collector/external"
	"github.com/Parag08/cryptomap/internal/config"
)

var cfg = config.Scan{SSHPorts: []int{22, 2222}, SMTPPorts: []int{25, 587}}

func TestEndpointsByProtocol(t *testing.T) {
	target := collector.Target{Ref: "Example.com", Params: map[string]string{
		collector.ParamHosts: "Example.com, mail.example.com:25,[::1]:2222\n[2001:db8::1], example.com:443",
		collector.ParamPorts: "443, 22",
	}}
	want := map[external.Protocol][]external.Endpoint{
		external.TLS:  {{Host: "example.com", Port: 443}, {Host: "2001:db8::1", Port: 443}},
		external.SSH:  {{Host: "example.com", Port: 22}, {Host: "::1", Port: 2222}, {Host: "2001:db8::1", Port: 22}},
		external.SMTP: {{Host: "mail.example.com", Port: 25}},
	}
	for p, w := range want {
		got, err := external.Endpoints(target, cfg, p)
		if err != nil || !slices.Equal(got, w) {
			t.Errorf("%s: got %v (%v), want %v", p, got, err, w)
		}
	}
	// Without host list the target itself is the host.
	got, err := external.Endpoints(collector.Target{Ref: "example.com", Params: map[string]string{"ports": "587"}}, cfg, external.SMTP)
	if err != nil || len(got) != 1 || got[0].Addr() != "example.com:587" || got[0].Subject().Port != 587 {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestEndpointsRejectsBadTargets(t *testing.T) {
	for name, tc := range map[string]struct {
		target collector.Target
		want   string
	}{
		"no host":       {collector.Target{}, "names no host"},
		"no port":       {collector.Target{Ref: "example.com"}, "has no port"},
		"bad port list": {collector.Target{Ref: "example.com", Params: map[string]string{"ports": "https"}}, "not a port"},
		"port zero":     {collector.Target{Ref: "example.com", Params: map[string]string{"hosts": "example.com:0"}}, "not a host or host:port"},
		"a URL":         {collector.Target{Ref: "x", Params: map[string]string{"hosts": "https://example.com/", "ports": "443"}}, "not a host or host:port"},
		"empty host":    {collector.Target{Ref: "x", Params: map[string]string{"hosts": ":443"}}, "not a host or host:port"},
	} {
		if _, err := external.Endpoints(tc.target, cfg, external.TLS); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
	}
}
