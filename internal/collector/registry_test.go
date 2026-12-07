package collector

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

type fake struct{ name string }

func (f fake) Name() string                                 { return f.name }
func (fake) Collect(context.Context, Target, Emitter) error { return nil }

// isolate gives the test an empty registry and restores the real one after.
func isolate(t *testing.T) {
	t.Helper()
	mu.Lock()
	saved, savedInvalid := registrations, invalid
	registrations, invalid = map[string]Registration{}, nil
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		registrations, invalid = saved, savedInvalid
		mu.Unlock()
	})
}

func registration(name string, kinds ...TargetKind) Registration {
	return Registration{Name: name, Kinds: kinds, New: func(Deps) (Collector, error) { return fake{name}, nil }}
}

func TestRegistry(t *testing.T) {
	isolate(t)
	Register(registration("external.tls", TargetDomain, TargetHostList))
	Register(registration("external.ssh", TargetDomain))
	Register(registration("aws.kms", TargetAWSAccount))

	if got, want := Names(TargetDomain), []string{"external.ssh", "external.tls"}; !slices.Equal(got, want) {
		t.Errorf("Names(domain) = %v, want %v", got, want)
	}
	if got := Names(TargetRepo); len(got) != 0 {
		t.Errorf("Names(repo) = %v", got)
	}
	c, err := New("aws.kms", Deps{})
	if err != nil || c.Name() != "aws.kms" {
		t.Errorf("New: %v, %v", c, err)
	}
	if _, err := New("aws.s3", Deps{}); err == nil || !strings.Contains(err.Error(), `"aws.s3" is not registered`) {
		t.Errorf("unregistered: %v", err)
	}
	all, err := For(TargetDomain, Deps{})
	if err != nil || len(all) != 2 || all[0].Name() != "external.ssh" || all[1].Name() != "external.tls" {
		t.Errorf("For(domain): %v, %v", all, err)
	}
	if all, err := For(TargetRepo, Deps{}); err != nil || len(all) != 0 {
		t.Errorf("For(repo): %v, %v", all, err)
	}
}

func TestConstructorError(t *testing.T) {
	isolate(t)
	boom := errors.New("bad config")
	Register(Registration{Name: "external.tls", Kinds: []TargetKind{TargetDomain}, New: func(Deps) (Collector, error) { return nil, boom }})
	if _, err := New("external.tls", Deps{}); !errors.Is(err, boom) || !strings.Contains(err.Error(), "collector external.tls: ") {
		t.Errorf("New: %v", err)
	}
	if _, err := For(TargetDomain, Deps{}); !errors.Is(err, boom) {
		t.Errorf("For: %v", err)
	}
}

// A bad registration is a programming error. It must not panic in init, and
// must not go unnoticed: every later lookup fails.
func TestBadRegistrations(t *testing.T) {
	for name, tc := range map[string]struct {
		bad  Registration
		want string
	}{
		"duplicate":      {registration("external.tls", TargetRepo), `"external.tls" registered twice`},
		"no name":        {registration("", TargetDomain), "incomplete registration"},
		"no kinds":       {registration("external.dns"), `incomplete registration "external.dns"`},
		"no constructor": {Registration{Name: "external.dns", Kinds: []TargetKind{TargetDomain}}, "incomplete registration"},
	} {
		t.Run(name, func(t *testing.T) {
			isolate(t)
			Register(registration("external.tls", TargetDomain))
			Register(tc.bad)
			if _, err := New("external.tls", Deps{}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("New: %v, want an error containing %q", err, tc.want)
			}
			if _, err := For(TargetDomain, Deps{}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("For: %v, want an error containing %q", err, tc.want)
			}
			// The first registration was not replaced.
			if got := Names(TargetDomain); !slices.Equal(got, []string{"external.tls"}) {
				t.Errorf("Names(domain) = %v", got)
			}
		})
	}
}
