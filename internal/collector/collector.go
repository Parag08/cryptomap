// Package collector defines the Collector interface and the registry collectors register in.
//
// Collectors emit raw observations and never classify or score them
// (docs/ARCHITECTURE.md §4).
package collector

import (
	"context"
	"errors"
	"log/slog"

	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/model"
)

// TargetKind is the kind of thing a scan is pointed at.
type TargetKind string

// Target kinds.
const (
	TargetDomain     TargetKind = "domain"
	TargetHostList   TargetKind = "host-list"
	TargetAWSAccount TargetKind = "aws-account"
	TargetRepo       TargetKind = "repo"
)

// Params understood by the external collectors.
const (
	// ParamHosts is a comma-separated list of "host" or "host:port" to probe.
	// Without it the target's Ref is the only host.
	ParamHosts = "hosts"
	// ParamPorts is a comma-separated list of ports for hosts given without one.
	ParamPorts = "ports"
	// ParamDiscover set to "true" adds the hosts found by subdomain discovery
	// to a domain target before the collectors run.
	ParamDiscover = "discover"
)

// Target is what one scan covers.
type Target struct {
	Kind   TargetKind
	Ref    string            // "example.com", "123456789012", "github.com/org/repo"
	Params map[string]string // connector-specific
	// OwnershipProven is set by the caller once the operator has proved or
	// asserted ownership: --i-own-this in the CLI, verification of the
	// source (TXT record or file) in server mode. Collectors that connect to the target refuse without it.
	OwnershipProven bool
}

// ErrOwnershipNotProven is returned by a collector that would actively probe a
// target whose ownership was not proven.
var ErrOwnershipNotProven = errors.New("active scan refused: ownership of the target is not proven")

// Emitter receives what a collector finds. A collector calls it from one
// goroutine at a time.
type Emitter interface {
	Observation(model.Observation)
	// Error reports a failure for one host, region or file; the collector
	// carries on.
	Error(model.ScanError)
}

// Collector gathers raw facts from one kind of source.
type Collector interface {
	Name() string // "external.tls", "aws.kms", "code.semgrep"
	// Collect returns an error only when the whole target could not be
	// scanned (bad target, cancelled context).
	Collect(ctx context.Context, t Target, emit Emitter) error
}

// Deps is what a collector may be built from.
type Deps struct {
	Scan config.Scan
	AWS  config.AWS
	Code config.Code
	// DataDir replaces the embedded data files when set.
	DataDir string
	// RulesDir replaces the embedded Semgrep rules when set.
	RulesDir   string
	Algorithms *classify.Registry
	Logger     *slog.Logger
	// PublicOnly refuses active probe connections to non-public IP addresses
	// (loopback, RFC 1918, link-local/IMDS, CGNAT) after DNS resolution.
	// Set by `cryptomap serve` to prevent SSRF; CLI scans leave it false.
	PublicOnly bool
}
