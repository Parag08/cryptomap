package external

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/model"
)

// Endpoint is one host and port to probe.
type Endpoint struct {
	Host string
	Port int
}

// Addr is the endpoint as host:port.
func (e Endpoint) Addr() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

// Subject is the endpoint as an observation's subject.
func (e Endpoint) Subject() model.SubjectRef { return model.SubjectRef{Host: e.Host, Port: e.Port} }

// Protocol is what a port is probed for.
type Protocol string

// Protocols. A port speaks SSH or SMTP when the configuration says so
// (CRYPTOMAP_SCAN_SSH_PORTS, CRYPTOMAP_SCAN_SMTP_PORTS) and TLS otherwise, so
// each endpoint is probed by exactly one collector.
const (
	TLS  Protocol = "tls"
	SSH  Protocol = "ssh"
	SMTP Protocol = "smtp"
)

// ProtocolOf says which collector probes a port.
func ProtocolOf(cfg config.Scan, port int) Protocol {
	switch {
	case slices.Contains(cfg.SSHPorts, port):
		return SSH
	case slices.Contains(cfg.SMTPPorts, port):
		return SMTP
	}
	return TLS
}

// Endpoints reads the target's host and port lists and returns the endpoints
// that speak the given protocol.
func Endpoints(t collector.Target, cfg config.Scan, p Protocol) ([]Endpoint, error) {
	all, err := allEndpoints(t)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(e Endpoint) bool { return ProtocolOf(cfg, e.Port) != p }), nil
}

func allEndpoints(t collector.Target) ([]Endpoint, error) {
	hosts := splitList(t.Params[collector.ParamHosts])
	if len(hosts) == 0 {
		hosts = splitList(t.Ref)
	}
	if len(hosts) == 0 {
		return nil, errors.New("the target names no host")
	}
	var ports []int
	for _, s := range splitList(t.Params[collector.ParamPorts]) {
		n, err := parsePort(s)
		if err != nil {
			return nil, err
		}
		ports = append(ports, n)
	}
	var out []Endpoint
	seen := map[Endpoint]bool{}
	add := func(e Endpoint) {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	for _, h := range hosts {
		host, portText, err := net.SplitHostPort(h)
		if err != nil { // no port given
			host = strings.Trim(h, "[]")
			if host == "" || strings.ContainsAny(host, " /") {
				return nil, fmt.Errorf("%q is not a host or host:port", h)
			}
			if len(ports) == 0 {
				return nil, fmt.Errorf("%q has no port and the target lists none", h)
			}
			for _, port := range ports {
				add(Endpoint{strings.ToLower(host), port})
			}
			continue
		}
		port, err := parsePort(portText)
		if err != nil || host == "" {
			return nil, fmt.Errorf("%q is not a host or host:port", h)
		}
		add(Endpoint{strings.ToLower(host), port})
	}
	return out, nil
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == '\t' })
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("%q is not a port", s)
	}
	return n, nil
}
