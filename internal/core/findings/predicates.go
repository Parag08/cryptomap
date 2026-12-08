package findings

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

// predicate decides whether a rule fires for an asset, and names the crypto
// uses that made it fire.
type predicate struct {
	match func(v view, p Params) ([]*inventory.Use, bool)
	// check rejects parameters the predicate cannot work with.
	check func(p Params) error
}

func noParams(Params) error { return nil }

func needs(what string, ok func(Params) bool) func(Params) error {
	return func(p Params) error {
		if !ok(p) {
			return errors.New("params need " + what)
		}
		return nil
	}
}

// predicates are the triggers rules.yaml can name in `when`.
var predicates = map[string]predicate{
	// The endpoint offers key exchange, none of it hybrid or post-quantum.
	// Not claimed when a hybrid group's probe went unanswered.
	"kex-classical-only": {check: noParams, match: func(v view, _ Params) ([]*inventory.Use, bool) {
		kex := v.keyExchange()
		return kex, len(kex) > 0 && !slices.ContainsFunc(kex, quantumSafe) && !v.kexIncomplete()
	}},
	// Every hybrid or post-quantum key exchange the endpoint offers is a
	// pre-standard draft.
	"kex-deprecated-only": {check: noParams, match: func(v view, _ Params) ([]*inventory.Use, bool) {
		var safe, drafts []*inventory.Use
		for _, u := range v.keyExchange() {
			if quantumSafe(u) {
				safe = append(safe, u)
				if u.Deprecated {
					drafts = append(drafts, u)
				}
			}
		}
		// The drafts are quantum-safe, so they would score zero; the finding
		// is ranked by the classical groups the endpoint falls back to.
		return v.classicalKeyExchange(), len(drafts) > 0 && len(drafts) == len(safe) && !v.kexIncomplete()
	}},
	// The certificate's key or signature is breakable by a quantum computer.
	"cert-classical": {check: noParams, match: func(v view, _ Params) ([]*inventory.Use, bool) {
		var hit []*inventory.Use
		for _, u := range v.uses {
			if (u.Context == model.ContextCertKey || u.Context == model.ContextCertSig) && u.Status == model.StatusVulnerable {
				hit = append(hit, u)
			}
		}
		return hit, len(hit) > 0
	}},
	// An algorithm the registry does not know.
	"unknown-algorithm": {check: noParams, match: func(v view, _ Params) ([]*inventory.Use, bool) {
		var hit []*inventory.Use
		for _, u := range v.uses {
			if u.Status == model.StatusUnknown {
				hit = append(hit, u)
			}
		}
		return hit, len(hit) > 0
	}},
	"cert-expired": {check: noParams, match: func(v view, _ Params) ([]*inventory.Use, bool) {
		notAfter, ok := v.time(inventory.LabelCertNotAfter)
		return nil, ok && !v.opts.Now.Before(notAfter)
	}},
	// Not yet expired, and within the warning window.
	"cert-expiring": {check: noParams, match: func(v view, _ Params) ([]*inventory.Use, bool) {
		notAfter, ok := v.time(inventory.LabelCertNotAfter)
		warn := time.Duration(v.opts.CertExpiryWarnDays) * 24 * time.Hour
		return nil, ok && v.opts.Now.Before(notAfter) && !v.opts.Now.Add(warn).Before(notAfter)
	}},
	// The endpoint accepts one of the listed TLS versions.
	"tls-version-accepted": {
		check: needs("versions", func(p Params) bool { return len(p.Versions) > 0 }),
		match: func(v view, p Params) ([]*inventory.Use, bool) {
			accepted, known := v.versions()
			return nil, known && slices.ContainsFunc(p.Versions, func(want string) bool { return slices.Contains(accepted, want) })
		},
	},
	// The endpoint speaks TLS but accepts none of the listed versions.
	"tls-version-missing": {
		check: needs("versions", func(p Params) bool { return len(p.Versions) > 0 }),
		match: func(v view, p Params) ([]*inventory.Use, bool) {
			accepted, known := v.versions()
			unknown := strings.Split(v.asset.Labels[inventory.LabelTLSVersionsUnknown], ",")
			has := func(list []string) bool {
				return slices.ContainsFunc(p.Versions, func(want string) bool { return slices.Contains(list, want) })
			}
			// A version whose probe went unanswered is not proven missing.
			return nil, known && !has(accepted) && !has(unknown)
		},
	},
	// The certificate's key is one of the listed algorithms and shorter than min_bits.
	"cert-weak-key": {
		check: needs("algorithms and min_bits", func(p Params) bool { return len(p.Algorithms) > 0 && p.MinBits > 0 }),
		match: func(v view, p Params) ([]*inventory.Use, bool) {
			bits, err := strconv.Atoi(v.asset.Labels[inventory.LabelKeyBits])
			weak := err == nil && bits < p.MinBits && slices.Contains(p.Algorithms, v.asset.Labels[inventory.LabelKeyAlgorithm])
			return v.inContext(model.ContextCertKey), weak
		},
	},
	// The certificate is signed with one of the listed hashes. Roots are
	// excluded: a root's self-signature is not what clients rely on.
	"cert-weak-signature-hash": {
		check: needs("hashes", func(p Params) bool { return len(p.Hashes) > 0 }),
		match: func(v view, p Params) ([]*inventory.Use, bool) {
			hash := v.asset.Labels[inventory.LabelCertSigHash]
			weak := hash != "" && slices.Contains(p.Hashes, hash) && v.asset.Labels[inventory.LabelCertPosition] != payload.PositionRoot
			return v.inContext(model.ContextCertSig), weak
		},
	},
	// The SSH server offers an algorithm whose name matches one of the
	// listed patterns (path.Match syntax, lower case).
	"ssh-offers": {
		check: func(p Params) error {
			if len(p.Algorithms) == 0 {
				return errors.New("needs algorithms")
			}
			for _, pattern := range p.Algorithms {
				if _, err := path.Match(pattern, ""); err != nil {
					return fmt.Errorf("algorithms: bad pattern %q", pattern)
				}
			}
			return nil
		},
		match: func(v view, p Params) ([]*inventory.Use, bool) {
			offered := strings.Split(strings.ToLower(v.asset.Labels[inventory.LabelSSHAlgorithms]), ",")
			return nil, slices.ContainsFunc(offered, func(name string) bool {
				return slices.ContainsFunc(p.Algorithms, func(pattern string) bool {
					ok, _ := path.Match(pattern, name)
					return ok
				})
			})
		},
	},
	// A KMS key whose algorithm a quantum computer breaks.
	"kms-asymmetric": {check: noParams, match: func(v view, _ Params) ([]*inventory.Use, bool) {
		var hit []*inventory.Use
		for _, u := range v.inContext(model.ContextConfigured) {
			if u.Status == model.StatusVulnerable {
				hit = append(hit, u)
			}
		}
		return hit, v.asset.Labels[inventory.LabelKMSSpec] != "" && len(hit) > 0
	}},
	// A KMS key whose automatic rotation is switched off. Keys rotation does
	// not apply to (asymmetric, HMAC, AWS-managed, imported) do not say.
	"kms-rotation-off": {check: noParams, match: func(v view, _ Params) ([]*inventory.Use, bool) {
		return nil, v.asset.Labels[inventory.LabelKMSRotation] == "false"
	}},
	// A manifest names a version of a crypto library that has no
	// post-quantum algorithms.
	"dependency-below-pq-min": {check: noParams, match: func(v view, _ Params) ([]*inventory.Use, bool) {
		return nil, v.asset.Labels[inventory.LabelDepBelowPQMin] != ""
	}},
	// Fires only for what is found in code, where the Semgrep rule names
	// the finding rule (see Evaluate): pq.code.asym-call and the like have
	// no trigger of their own.
	"code-match": {check: noParams, match: func(view, Params) ([]*inventory.Use, bool) { return nil, false }},
	// A self-signed leaf certificate on an internet-facing endpoint.
	"cert-self-signed-public": {check: noParams, match: func(v view, _ Params) ([]*inventory.Use, bool) {
		return nil, v.asset.Labels[inventory.LabelCertSelf] == "true" &&
			v.asset.Labels[inventory.LabelCertPosition] == payload.PositionLeaf && v.asset.Exposure == model.ExposureInternet
	}},
}

func quantumSafe(u *inventory.Use) bool {
	return u.Status == model.StatusHybrid || u.Status == model.StatusSafe
}

// codeMatches returns the uses a Semgrep match found as evidence for the
// rule being evaluated, and whether any match at this code location is
// evidence for it.
func (v view) codeMatches() ([]*inventory.Use, bool) {
	var hit []*inventory.Use
	for _, u := range v.uses {
		if slices.Contains(u.FindingRules, v.rule.ID) {
			hit = append(hit, u)
		}
	}
	return hit, len(hit) > 0 || slices.Contains(inventory.SplitSet(v.asset.Labels[inventory.LabelCodeFindingRules]), v.rule.ID)
}

// dependencyConfidence is the confidence of the manifest that names a
// library version without post-quantum support.
func (v view) dependencyConfidence() (float64, bool) {
	c, err := strconv.ParseFloat(v.asset.Labels[inventory.LabelDepConfidence], 64)
	return c, err == nil && v.asset.Type == model.AssetDependency
}

// keyExchange returns the asset's key-exchange uses: supported, negotiated,
// or configured (a load balancer's TLS policy).
func (v view) keyExchange() []*inventory.Use {
	var out []*inventory.Use
	for _, u := range v.uses {
		if u.Purpose == model.PurposeKeyExchange && (u.Context == model.ContextSupported || u.Context == model.ContextNegotiated || u.Context == model.ContextConfigured) {
			out = append(out, u)
		}
	}
	return out
}

func (v view) kexIncomplete() bool { return v.asset.Labels[inventory.LabelTLSKexIncomplete] == "true" }

func (v view) classicalKeyExchange() []*inventory.Use {
	var out []*inventory.Use
	for _, u := range v.keyExchange() {
		if !quantumSafe(u) {
			out = append(out, u)
		}
	}
	return out
}

func (v view) inContext(context string) []*inventory.Use {
	var out []*inventory.Use
	for _, u := range v.uses {
		if u.Context == context {
			out = append(out, u)
		}
	}
	return out
}

func (v view) time(label string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, v.asset.Labels[label])
	return t, err == nil
}

// versions returns the TLS versions the endpoint accepts. known is false for
// an asset the TLS probe did not describe.
func (v view) versions() (accepted []string, known bool) {
	list, ok := v.asset.Labels[inventory.LabelTLSVersions]
	if !ok || list == "" {
		return nil, false
	}
	return strings.Split(list, ","), true
}

// longLived reports whether the asset's signatures stay trusted long enough
// to matter once a quantum computer exists (RISK_MODEL §1a): a CA
// certificate valid for more than the given number of years, or a key marked
// as a long-lived signer (a KMS signing key).
func (v view) longLived(years int) bool {
	if v.asset.Labels[inventory.LabelLongLivedSigner] == "true" {
		return true
	}
	notBefore, ok1 := v.time(inventory.LabelCertNotBefore)
	notAfter, ok2 := v.time(inventory.LabelCertNotAfter)
	return ok1 && ok2 && v.asset.Labels[inventory.LabelCertIsCA] == "true" && notAfter.After(notBefore.AddDate(years, 0, 0))
}
