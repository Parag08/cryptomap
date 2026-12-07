package pipeline

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const (
	account   = "123456789012"
	kmsARN    = "arn:aws:kms:us-east-1:" + account + ":key/1"
	acmARN    = "arn:aws:acm:us-east-1:" + account + ":certificate/1"
	lbARN     = "arn:aws:elasticloadbalancing:us-east-1:" + account + ":loadbalancer/app/web/1"
	listener  = "arn:aws:elasticloadbalancing:us-east-1:" + account + ":listener/app/web/1/1"
	lbDNSName = "web-1.us-east-1.elb.amazonaws.com"
)

func from(t *testing.T, source string, subject model.SubjectRef, kind model.ObsKind, body any) model.Observation {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return model.Observation{Source: source, ObservedAt: now, Subject: subject, Kind: kind, PayloadVersion: 1, Payload: raw}
}

func awsObs(t *testing.T, source, arn string, kind model.ObsKind, body any) model.Observation {
	return from(t, source, model.SubjectRef{ARN: arn}, kind, body)
}

func asset(t *testing.T, inv inventory.Inventory, typ model.AssetType, natural string) inventory.Asset {
	t.Helper()
	for _, a := range inv.Assets {
		if a.Type == typ && a.Natural == natural {
			return a
		}
	}
	t.Fatalf("no %s asset %s", typ, natural)
	return inventory.Asset{}
}

func links(inv inventory.Inventory, name func(inventory.Ref) string) []string {
	var out []string
	for _, l := range inv.Links {
		out = append(out, name(l.From)+" "+l.Relation+" "+name(l.To))
	}
	return out
}

func kms(t *testing.T, spec, usage string, change func(*payload.KMSKey)) model.Observation {
	k := payload.KMSKey{ARN: kmsARN, Region: "us-east-1", KeySpec: spec, KeyUsage: usage, State: "Enabled", KeyManager: "CUSTOMER", Aliases: []string{"alias/signing"}}
	if change != nil {
		change(&k)
	}
	return awsObs(t, "aws.kms", k.ARN, model.ObsKMSKey, k)
}

// docs/RISK_MODEL.md §6: the KMS row.
func TestKMSKeys(t *testing.T) {
	t.Run("RSA signing key", func(t *testing.T) {
		inv := build(t, options(), kms(t, "RSA_2048", "SIGN_VERIFY", nil))
		f := finding(t, inv, "pq.kms.asym-key")
		want := model.RiskFactors{Urgency: 0.8, Exposure: 0.5, Doability: 0.85, Confidence: 1, SecrecyYears: 10, MigrationYears: 3, HorizonYears: 10}
		if f.RiskScore != 34 || f.Severity != model.SeverityMedium || f.Wave != model.WaveNext || f.RiskFactors != want {
			t.Errorf("%+v", f)
		}
		if f.Asset != (inventory.Ref{Type: model.AssetKey, Natural: kmsARN}) || len(f.Uses) != 1 ||
			f.Uses[0].Algorithm != "rsa-2048" || f.Uses[0].Purpose != model.PurposeSignature || f.Uses[0].Context != model.ContextConfigured {
			t.Errorf("%+v", f)
		}
		a := asset(t, inv, model.AssetKey, kmsARN)
		if a.Exposure != model.ExposureInternal || a.Name != "alias/signing" || a.Labels[inventory.LabelKMSUsage] != "SIGN_VERIFY" ||
			a.Labels[inventory.LabelRegion] != "us-east-1" {
			t.Errorf("%+v", a)
		}
		if got := rules(inv, kmsARN); !slices.Equal(got, []string{"pq.kms.asym-key"}) {
			t.Errorf("rules %v", got)
		}
	})
	t.Run("RSA encryption key is scored by its secrecy lifetime", func(t *testing.T) {
		f := finding(t, build(t, options(), kms(t, "RSA_4096", "ENCRYPT_DECRYPT", nil)), "pq.kms.asym-key")
		// U 0.65 × E 0.5 × D 0.85 × C 1.
		if f.RiskScore != 27.6 || f.RiskFactors.Urgency != 0.65 || f.Uses[0].Purpose != model.PurposeEncryption {
			t.Errorf("%+v", f)
		}
	})
	t.Run("ECDH key agreement key", func(t *testing.T) {
		f := finding(t, build(t, options(), kms(t, "ECC_NIST_P256", "KEY_AGREEMENT", nil)), "pq.kms.asym-key")
		// The key does ECDH, not ECDSA.
		if f.Uses[0].Purpose != model.PurposeKeyExchange || f.RiskFactors.Urgency != 0.65 || f.Uses[0].Algorithm != "ecdhe-p256" {
			t.Errorf("%+v", f)
		}
	})
	off, on := false, true
	for name, tc := range map[string]struct {
		obs  model.Observation
		want []string
	}{
		"post-quantum signing key":       {kms(t, "ML_DSA_65", "SIGN_VERIFY", nil), nil},
		"symmetric key, rotation on":     {kms(t, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", func(k *payload.KMSKey) { k.RotationEnabled = &on }), nil},
		"symmetric key, rotation off":    {kms(t, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", func(k *payload.KMSKey) { k.RotationEnabled = &off }), []string{"hygiene.kms.rotation-off"}},
		"rotation does not apply":        {kms(t, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", func(k *payload.KMSKey) { k.KeyManager = "AWS" }), nil},
		"HMAC key":                       {kms(t, "HMAC_256", "GENERATE_VERIFY_MAC", nil), nil},
		"a key spec the registry lacks":  {kms(t, "FROB_9000", "SIGN_VERIFY", nil), []string{"pq.unknown"}},
		"a key usage AWS adds later":     {kms(t, "RSA_2048", "SOMETHING_NEW", nil), []string{"pq.kms.asym-key"}},
		"asymmetric key and no rotation": {kms(t, "RSA_2048", "SIGN_VERIFY", func(k *payload.KMSKey) { k.RotationEnabled = &off }), []string{"hygiene.kms.rotation-off", "pq.kms.asym-key"}},
	} {
		t.Run(name, func(t *testing.T) {
			inv := build(t, options(), tc.obs)
			if got := rules(inv, kmsARN); !slices.Equal(got, tc.want) {
				t.Errorf("rules %v, want %v", got, tc.want)
			}
			if len(inv.Uses) != 1 {
				t.Errorf("uses %+v", inv.Uses)
			}
		})
	}
	t.Run("rotation finding", func(t *testing.T) {
		f := finding(t, build(t, options(), kms(t, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", func(k *payload.KMSKey) { k.RotationEnabled = &off })), "hygiene.kms.rotation-off")
		if f.Severity != model.SeverityLow || f.Kind != inventory.KindHygiene || f.RiskScore != 20 {
			t.Errorf("%+v", f)
		}
	})
}

func lb(t *testing.T, change func(*payload.LBPolicy)) model.Observation {
	p := payload.LBPolicy{
		ARN: listener, Region: "us-east-1", LoadBalancerARN: lbARN, DNSName: "Web-1.us-east-1.elb.amazonaws.com", Scheme: "internet-facing",
		ListenerPort: 443, ListenerProtocol: "HTTPS", PolicyName: "ELBSecurityPolicy-TLS13-1-2-2021-06",
		Protocols: []string{"TLSv1.2", "TLSv1.3"}, CertificateARNs: []string{acmARN}, Owner: "team-web",
	}
	if change != nil {
		change(&p)
	}
	return awsObs(t, "aws.elbv2", p.ARN, model.ObsLBPolicy, p)
}

func TestLoadBalancerPolicy(t *testing.T) {
	t.Run("classical policy, internet-facing", func(t *testing.T) {
		inv := build(t, options(), lb(t, nil))
		f := finding(t, inv, "pq.lb.classical-policy")
		if f.RiskScore != 65 || f.Severity != model.SeverityHigh || f.Wave != model.WaveNow || f.RiskFactors.Exposure != 1 || f.RiskFactors.Doability != 1 {
			t.Errorf("%+v", f)
		}
		a := asset(t, inv, model.AssetCloudResource, listener)
		if a.Exposure != model.ExposureInternet || a.Name != lbDNSName+":443" || a.Labels[inventory.LabelOwnerTag] != "team-web" ||
			a.Labels[inventory.LabelTLSPolicy] != "ELBSecurityPolicy-TLS13-1-2-2021-06" || a.Labels[inventory.LabelDNSName] != lbDNSName {
			t.Errorf("%+v", a)
		}
		if got := rules(inv, listener); !slices.Equal(got, []string{"pq.lb.classical-policy"}) {
			t.Errorf("rules %v", got)
		}
	})
	t.Run("classical policy, internal", func(t *testing.T) {
		inv := build(t, options(), lb(t, func(p *payload.LBPolicy) { p.Scheme = "internal" }))
		if f := finding(t, inv, "pq.lb.classical-policy"); f.RiskScore != 32.5 || f.RiskFactors.Exposure != 0.5 {
			t.Errorf("%+v", f)
		}
	})
	t.Run("post-quantum policy", func(t *testing.T) {
		inv := build(t, options(), lb(t, func(p *payload.LBPolicy) {
			p.PolicyName, p.PQHybrid = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", true
		}))
		if len(inv.Findings) != 0 {
			t.Errorf("findings %+v", inv.Findings)
		}
		if len(inv.Uses) != 1 || inv.Uses[0].Status != model.StatusHybrid || inv.Uses[0].Algorithm != "x25519mlkem768" {
			t.Errorf("uses %+v", inv.Uses)
		}
	})
	t.Run("a listener without a policy has no key exchange", func(t *testing.T) {
		inv := build(t, options(), lb(t, func(p *payload.LBPolicy) { p.PolicyName = "" }))
		if len(inv.Findings) != 0 || len(inv.Uses) != 0 || len(inv.Assets) != 1 || inv.Readiness != nil {
			t.Errorf("%+v", inv)
		}
	})
}

func match(t *testing.T, change func(*payload.CodeMatch)) model.Observation {
	mtime := now.AddDate(0, -3, 0)
	m := payload.CodeMatch{
		Repo: "github.com/acme/billing", Commit: "0123abc", Path: "internal/auth/keys.go", Line: 42, EndLine: 42,
		RuleID: "cryptomap.go.rsa-generate-key", AlgorithmHint: "rsa", PurposeHint: "unknown", FindingRuleHint: "pq.code.asym-call",
		Snippet: "key, err := rsa.GenerateKey(rand.Reader, 2048)", Language: "go", FileMTime: &mtime,
	}
	if change != nil {
		change(&m)
	}
	return from(t, "code.semgrep", model.SubjectRef{Repo: m.Repo, Path: m.Path, Line: m.Line}, model.ObsCodeMatch, m)
}

// docs/RISK_MODEL.md §6: the code rows, and §1b: the confidence of code.
func TestCodeMatches(t *testing.T) {
	const where = "github.com/acme/billing@internal/auth/keys.go:42"
	t.Run("rsa.GenerateKey in a file changed 3 months ago", func(t *testing.T) {
		inv := build(t, options(), match(t, nil))
		f := finding(t, inv, "pq.code.asym-call")
		want := model.RiskFactors{Urgency: 0.5, Exposure: 0.7, Doability: 0.85, Confidence: 0.7, SecrecyYears: 10, MigrationYears: 3, HorizonYears: 10}
		if f.RiskScore != 20.8 || f.Severity != model.SeverityLow || f.Wave != model.WaveNext || f.RiskFactors != want {
			t.Errorf("%+v", f)
		}
		if f.Asset != (inventory.Ref{Type: model.AssetCodeLocation, Natural: where}) || len(f.Uses) != 1 ||
			f.Uses[0].Algorithm != "rsa" || f.Uses[0].Context != model.ContextCodeCall || f.Uses[0].Purpose != model.PurposeUnknown {
			t.Errorf("%+v", f)
		}
		a := asset(t, inv, model.AssetCodeLocation, where)
		if a.Exposure != model.ExposureUnknown || a.Name != "internal/auth/keys.go:42" || a.Labels[inventory.LabelCodeLanguage] != "go" ||
			a.Labels[inventory.LabelCodeCommit] != "0123abc" || a.Labels[inventory.LabelCodePath] != "internal/auth/keys.go" {
			t.Errorf("%+v", a)
		}
		repo := asset(t, inv, model.AssetRepo, "github.com/acme/billing")
		if repo.Exposure != model.ExposureUnknown || len(inv.Links) != 1 || inv.Links[0].Relation != model.RelationContains {
			t.Errorf("repo %+v, links %+v", repo, inv.Links)
		}
		var excerpt map[string]any
		if err := json.Unmarshal(inv.Uses[0].Evidence[0].Excerpt, &excerpt); err != nil || excerpt["rule_id"] != "cryptomap.go.rsa-generate-key" ||
			!strings.Contains(excerpt["snippet"].(string), "rsa.GenerateKey") || inv.Uses[0].Evidence[0].Source != "code.semgrep" {
			t.Errorf("evidence %s, %v", inv.Uses[0].Evidence[0].Excerpt, err)
		}
		// Only the code location counts towards readiness: the repo has no crypto of its own.
		if inv.Readiness == nil || inv.Readiness.Assets != 1 {
			t.Errorf("readiness %+v", inv.Readiness)
		}
	})
	old, edge := now.AddDate(-3, 0, 0), now.AddDate(-2, 0, 0)
	for name, tc := range map[string]struct {
		change     func(*payload.CodeMatch)
		confidence float64
		score      float64
		severity   model.Severity
	}{
		"the same call in testdata":          {func(m *payload.CodeMatch) { m.Path, m.LowConfidence = "testdata/keys.go", true }, 0.2, 6, model.SeverityInfo},
		"a file changed 3 years ago":         {func(m *payload.CodeMatch) { m.FileMTime = &old }, 0.5, 14.9, model.SeverityLow},
		"a file changed exactly 2 years ago": {func(m *payload.CodeMatch) { m.FileMTime = &edge }, 0.5, 14.9, model.SeverityLow},
		"a file of unknown age":              {func(m *payload.CodeMatch) { m.FileMTime = nil }, 0.5, 14.9, model.SeverityLow},
		"an old file under a test path":      {func(m *payload.CodeMatch) { m.FileMTime, m.LowConfidence = &old, true }, 0.2, 6, model.SeverityInfo},
	} {
		t.Run(name, func(t *testing.T) {
			f := finding(t, build(t, options(), match(t, tc.change)), "pq.code.asym-call")
			if f.RiskFactors.Confidence != tc.confidence || f.RiskScore != tc.score || f.Severity != tc.severity {
				t.Errorf("%+v", f)
			}
		})
	}

	for name, tc := range map[string]struct {
		change func(*payload.CodeMatch)
		rule   string
		check  func(*testing.T, inventory.Finding, inventory.Inventory)
	}{
		"JWT signed with RS256": {
			func(m *payload.CodeMatch) {
				m.RuleID, m.PurposeHint, m.FindingRuleHint = "cryptomap.js.jwt-sign-rs", "signature", "pq.jwt.classical-alg"
			}, "pq.jwt.classical-alg",
			func(t *testing.T, f inventory.Finding, _ inventory.Inventory) {
				// U 0.5 (signature, other) × E 0.7 × D 0.85 × C 0.7.
				if f.RiskScore != 20.8 || f.Wave != model.WaveNext || f.Uses[0].Purpose != model.PurposeSignature {
					t.Errorf("%+v", f)
				}
			},
		},
		"ECDH key exchange is scored by the secrecy lifetime": {
			func(m *payload.CodeMatch) { m.AlgorithmHint, m.PurposeHint = "ecdhe-x25519", "key-exchange" }, "pq.code.asym-call",
			func(t *testing.T, f inventory.Finding, _ inventory.Inventory) {
				if f.RiskFactors.Urgency != 0.65 || f.RiskScore != 27.1 {
					t.Errorf("%+v", f)
				}
			},
		},
		"MD5": {
			func(m *payload.CodeMatch) {
				m.RuleID, m.AlgorithmHint, m.PurposeHint, m.FindingRuleHint = "cryptomap.go.md5", "md5", "hash", "hygiene.code.broken-algo"
			}, "hygiene.code.broken-algo",
			func(t *testing.T, f inventory.Finding, _ inventory.Inventory) {
				if f.Severity != model.SeverityMedium || f.Kind != inventory.KindHygiene || f.RiskScore != 40 || len(f.Uses) != 1 || f.Uses[0].Algorithm != "md5" {
					t.Errorf("%+v", f)
				}
			},
		},
		"an algorithm the rule cannot see": {
			func(m *payload.CodeMatch) { m.AlgorithmHint, m.FindingRuleHint = "unknown", "pq.unknown" }, "pq.unknown",
			func(t *testing.T, f inventory.Finding, inv inventory.Inventory) {
				// U 0.6 (needs review) × E 0.7 × D 0.85 × C 0.7.
				if f.RiskScore != 25 || inv.Uses[0].Status != model.StatusUnknown || inv.Uses[0].Algorithm != "unknown" {
					t.Errorf("%+v, uses %+v", f, inv.Uses)
				}
			},
		},
		"an algorithm name the registry lacks is reviewed under the rule that found it": {
			func(m *payload.CodeMatch) { m.AlgorithmHint = "frobnicate-9000" }, "pq.code.asym-call",
			func(t *testing.T, f inventory.Finding, inv inventory.Inventory) {
				if f.RiskFactors.Urgency != 0.6 || inv.Uses[0].Status != model.StatusUnknown {
					t.Errorf("%+v", f)
				}
			},
		},
		"nginx without a hybrid group": {
			func(m *payload.CodeMatch) {
				m.RuleID, m.Path, m.Language = "cryptomap.config.nginx-ecdh-curve-classical", "deploy/nginx.conf", "nginx"
				m.AlgorithmHint, m.PurposeHint, m.FindingRuleHint = "ecdhe-x25519", "key-exchange", "pq.kex.classical-only"
			}, "pq.kex.classical-only",
			func(t *testing.T, f inventory.Finding, _ inventory.Inventory) {
				// A configuration file: C 0.8, and the endpoint rule's wave and difficulty. U 0.65 × E 0.7 × D 1 × C 0.8.
				if f.RiskScore != 36.4 || f.Wave != model.WaveNow || f.RiskFactors.Confidence != 0.8 || f.Uses[0].Context != model.ContextConfigured {
					t.Errorf("%+v", f)
				}
			},
		},
		"Terraform KMS key": {
			func(m *payload.CodeMatch) {
				m.RuleID, m.Path, m.Language = "cryptomap.config.terraform-kms-rsa", "infra/kms.tf", "terraform"
				m.PurposeHint, m.FindingRuleHint = "signature", "pq.kms.asym-key"
			}, "pq.kms.asym-key",
			func(t *testing.T, f inventory.Finding, _ inventory.Inventory) {
				// Not a long-lived signer: that is known of a key seen in KMS, not of one in a file.
				if f.RiskFactors.Urgency != 0.5 || f.RiskFactors.Confidence != 0.8 || f.Asset.Type != model.AssetCodeLocation {
					t.Errorf("%+v", f)
				}
			},
		},
		"TLS 1.0 enabled in a file": {
			func(m *payload.CodeMatch) {
				m.RuleID, m.Path, m.Language = "cryptomap.config.nginx-tls-legacy", "deploy/nginx.conf", "nginx"
				m.AlgorithmHint, m.PurposeHint, m.FindingRuleHint = "TLSv1.0", "unknown", "hygiene.tls.legacy-version"
			}, "hygiene.tls.legacy-version",
			func(t *testing.T, f inventory.Finding, inv inventory.Inventory) {
				// A protocol version is not an algorithm: no crypto use, no readiness.
				if f.Severity != model.SeverityHigh || len(f.Uses) != 0 || len(inv.Uses) != 0 || inv.Readiness != nil {
					t.Errorf("%+v, uses %+v", f, inv.Uses)
				}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			inv := build(t, options(), match(t, tc.change))
			if len(inv.Findings) != 1 {
				t.Fatalf("findings %+v", inv.Findings)
			}
			tc.check(t, finding(t, inv, tc.rule), inv)
		})
	}

	for name, change := range map[string]func(*payload.CodeMatch){
		"a post-quantum algorithm": func(m *payload.CodeMatch) {
			m.AlgorithmHint, m.PurposeHint, m.FindingRuleHint = "mlkem768", "key-exchange", "none"
		},
		// The Semgrep rule says a finding, but what it found is safe.
		"a safe algorithm under a pq rule":     func(m *payload.CodeMatch) { m.AlgorithmHint = "ml-dsa-65" },
		"a finding rule rules.yaml lacks":      func(m *payload.CodeMatch) { m.FindingRuleHint = "pq.code.retired" },
		"no finding rule":                      func(m *payload.CodeMatch) { m.FindingRuleHint = "" },
		"an unknown algorithm, inventory only": func(m *payload.CodeMatch) { m.AlgorithmHint, m.FindingRuleHint = "unknown", "none" },
	} {
		t.Run(name, func(t *testing.T) {
			inv := build(t, options(), match(t, change))
			if len(inv.Findings) != 0 || len(inv.Uses) != 1 {
				t.Errorf("findings %+v, uses %+v", inv.Findings, inv.Uses)
			}
		})
	}

	t.Run("two matches on one line", func(t *testing.T) {
		inv := build(t, options(),
			match(t, nil),
			match(t, func(m *payload.CodeMatch) {
				m.RuleID, m.AlgorithmHint, m.PurposeHint, m.FindingRuleHint = "cryptomap.go.sha1", "sha1", "hash", "hygiene.code.broken-algo"
			}),
			match(t, func(m *payload.CodeMatch) {
				m.RuleID, m.AlgorithmHint, m.FindingRuleHint = "cryptomap.go.tls-min-version", "TLSv1.0", "hygiene.tls.legacy-version"
			}),
			match(t, func(m *payload.CodeMatch) {
				m.RuleID, m.AlgorithmHint, m.FindingRuleHint = "cryptomap.go.tls-min-version-11", "TLSv1.1", "hygiene.tls.legacy-version"
			}),
		)
		if got, want := rules(inv, where), []string{"hygiene.code.broken-algo", "hygiene.tls.legacy-version", "pq.code.asym-call"}; !slices.Equal(got, want) {
			t.Errorf("rules %v, want %v", got, want)
		}
		if f := finding(t, inv, "pq.code.asym-call"); len(f.Uses) != 1 || f.Uses[0].Algorithm != "rsa" {
			t.Errorf("%+v", f)
		}
		if len(inv.Assets) != 2 || len(inv.Uses) != 2 {
			t.Errorf("%d assets, %d uses", len(inv.Assets), len(inv.Uses))
		}
	})
	t.Run("the endpoint rules do not read a code location's labels", func(t *testing.T) {
		// An SSH-style rule with predicates of its own must not fire on code it was not named for.
		inv := build(t, options(), match(t, func(m *payload.CodeMatch) { m.AlgorithmHint, m.PurposeHint = "ecdhe-x25519", "key-exchange" }))
		if got := rules(inv, where); !slices.Equal(got, []string{"pq.code.asym-call"}) {
			t.Errorf("rules %v", got)
		}
	})
}

func dep(t *testing.T, version string, meets *bool, change func(*payload.Dependency)) model.Observation {
	d := payload.Dependency{
		Repo: "github.com/acme/billing", Commit: "0123abc", Ecosystem: "pypi", Name: "cryptography", Version: version,
		ManifestPath: "requirements.txt", MeetsPQMin: meets, PQMinVersion: "48.0.0",
	}
	if change != nil {
		change(&d)
	}
	return from(t, "code.deps", model.SubjectRef{Repo: d.Repo, Path: d.ManifestPath}, model.ObsDependency, d)
}

func TestDependencies(t *testing.T) {
	const natural = "github.com/acme/billing:pypi:cryptography"
	yes, no := true, false
	t.Run("below the first version with post-quantum algorithms", func(t *testing.T) {
		inv := build(t, options(), dep(t, "41.0.7", &no, nil))
		f := finding(t, inv, "pq.dep.no-pq-support")
		// A manifest is a configuration file: U 0.5 × E 0.7 × D 0.85 × C 0.8.
		want := model.RiskFactors{Urgency: 0.5, Exposure: 0.7, Doability: 0.85, Confidence: 0.8, SecrecyYears: 10, MigrationYears: 3, HorizonYears: 10}
		if f.RiskScore != 23.8 || f.Severity != model.SeverityLow || f.Wave != model.WaveNext || f.RiskFactors != want || f.Kind != inventory.KindPQ {
			t.Errorf("%+v", f)
		}
		if f.Asset != (inventory.Ref{Type: model.AssetDependency, Natural: natural}) || len(f.Uses) != 0 {
			t.Errorf("%+v", f)
		}
		a := asset(t, inv, model.AssetDependency, natural)
		if a.Name != "cryptography" || a.Labels[inventory.LabelDepVersions] != "41.0.7" || a.Labels[inventory.LabelDepPQMinVersion] != "48.0.0" ||
			a.Labels[inventory.LabelDepManifests] != "requirements.txt" || a.Labels[inventory.LabelDepEcosystem] != "pypi" {
			t.Errorf("%+v", a)
		}
		if len(inv.Links) != 1 || inv.Links[0].Relation != model.RelationDependsOn || inv.Links[0].From.Type != model.AssetRepo {
			t.Errorf("links %+v", inv.Links)
		}
		// A library has no crypto use, but its finding counts against readiness.
		if len(inv.Uses) != 0 || inv.Readiness == nil || inv.Readiness.Assets != 1 || inv.Readiness.Readiness != 76.2 {
			t.Errorf("uses %+v, readiness %+v", inv.Uses, inv.Readiness)
		}
	})
	for name, obs := range map[string]model.Observation{
		"a version with post-quantum algorithms": dep(t, "48.0.0", &yes, nil),
		"a version the manifest does not fix":    dep(t, "", nil, nil),
		"support that the version does not tell": dep(t, "24.0.0", nil, func(d *payload.Dependency) { d.Name, d.PQMinVersion = "pyopenssl", "" }),
	} {
		t.Run(name, func(t *testing.T) {
			inv := build(t, options(), obs)
			if len(inv.Findings) != 0 || len(inv.Assets) != 2 || inv.Readiness != nil {
				t.Errorf("findings %+v, %d assets, readiness %+v", inv.Findings, len(inv.Assets), inv.Readiness)
			}
		})
	}
	t.Run("an unpinned library with no post-quantum release", func(t *testing.T) {
		inv := build(t, options(), dep(t, "", &no, func(d *payload.Dependency) { d.Ecosystem, d.Name, d.PQMinVersion = "npm", "node-forge", "" }))
		f := finding(t, inv, "pq.dep.no-pq-support")
		a := asset(t, inv, model.AssetDependency, "github.com/acme/billing:npm:node-forge")
		if f.RiskScore != 23.8 || a.Labels[inventory.LabelDepBelowPQMin] != inventory.AnyVersion || a.Labels[inventory.LabelDepVersions] != "" {
			t.Errorf("%+v, labels %+v", f, a.Labels)
		}
	})
	t.Run("only a manifest under a test path", func(t *testing.T) {
		f := finding(t, build(t, options(), dep(t, "41.0.7", &no, func(d *payload.Dependency) { d.ManifestPath, d.LowConfidence = "test/requirements.txt", true })), "pq.dep.no-pq-support")
		if f.RiskFactors.Confidence != 0.2 || f.RiskScore != 6 || f.Severity != model.SeverityInfo {
			t.Errorf("%+v", f)
		}
	})
	t.Run("several versions in one repository are one asset", func(t *testing.T) {
		for _, observations := range [][]model.Observation{
			{
				dep(t, "48.0.0", &yes, func(d *payload.Dependency) { d.ManifestPath = "api/poetry.lock" }),
				dep(t, "3.4.8", &no, func(d *payload.Dependency) { d.ManifestPath, d.LowConfidence = "test/requirements.txt", true }),
				dep(t, "41.0.7", &no, nil),
				dep(t, "", nil, func(d *payload.Dependency) { d.ManifestPath = "docs/requirements.txt" }),
			},
			// In any order.
			{
				dep(t, "41.0.7", &no, nil),
				dep(t, "", nil, func(d *payload.Dependency) { d.ManifestPath = "docs/requirements.txt" }),
				dep(t, "3.4.8", &no, func(d *payload.Dependency) { d.ManifestPath, d.LowConfidence = "test/requirements.txt", true }),
				dep(t, "48.0.0", &yes, func(d *payload.Dependency) { d.ManifestPath = "api/poetry.lock" }),
			},
		} {
			inv := build(t, options(), observations...)
			a := asset(t, inv, model.AssetDependency, natural)
			if a.Labels[inventory.LabelDepVersions] != "3.4.8,41.0.7,48.0.0" || a.Labels[inventory.LabelDepBelowPQMin] != "3.4.8,41.0.7" ||
				a.Labels[inventory.LabelDepManifests] != "api/poetry.lock,docs/requirements.txt,requirements.txt,test/requirements.txt" {
				t.Errorf("%+v", a.Labels)
			}
			// The best sighting of an old version decides the confidence.
			if f := finding(t, inv, "pq.dep.no-pq-support"); len(inv.Findings) != 1 || f.RiskFactors.Confidence != 0.8 {
				t.Errorf("%+v", inv.Findings)
			}
		}
	})
}

// docs/ARCHITECTURE.md §5.4: the four correlation rules across the external
// scanner and AWS.
func TestCrossSourceCorrelation(t *testing.T) {
	leaf := cert("shop.example.com", func(c *payload.Certificate) {
		c.PubkeyAlg, c.PubkeyBits, c.Curve, c.SigAlg = "RSA", 2048, "", "SHA256-RSA"
	})
	notAfter := leaf.NotAfter
	acm := payload.ACMCert{
		ARN: acmARN, Region: "us-east-1", KeyAlgorithm: "RSA_2048", SignatureAlgorithm: "SHA256WITHRSA", Domains: []string{"shop.example.com"},
		InUseBy: []string{lbARN, "arn:aws:cloudfront::" + account + ":distribution/E1"}, NotAfter: &notAfter, Type: "AMAZON_ISSUED", Status: "ISSUED",
		SHA256Cert: strings.ToUpper(leaf.SHA256Cert), SHA256SPKI: leaf.SHA256SPKI, Owner: "team-web",
	}
	dist := payload.CloudFrontDist{
		ID: "E1", ARN: "arn:aws:cloudfront::" + account + ":distribution/E1", DomainName: "d111.cloudfront.net", Enabled: true,
		MinProtocol: "TLSv1.2_2021", CertSource: payload.CertSourceACM, ACMARN: acmARN,
	}
	api := payload.APIGWDomain{
		Name: "api.example.com", Region: "us-east-1", ARN: "arn:aws:apigateway:us-east-1::/domainnames/api.example.com",
		SecurityPolicy: "TLS_1_2", ACMARN: acmARN, EndpointTypes: []string{"PRIVATE"},
	}
	inv := build(t, options(),
		handshake(t, "shop.example.com", "X25519"), observation(t, "shop.example.com", model.ObsCertificate, leaf),
		handshake(t, "other.example.com", "X25519"),
		from(t, "external.dns", model.SubjectRef{Host: "shop.example.com"}, model.ObsDNSResolution,
			payload.DNSResolution{Name: "Shop.Example.com.", CNAMEs: []string{"edge.example.net.", "WEB-1.us-east-1.elb.amazonaws.com."}, Addresses: []string{"192.0.2.1"}}),
		from(t, "external.dns", model.SubjectRef{Host: "other.example.com"}, model.ObsDNSResolution,
			payload.DNSResolution{Name: "other.example.com", Addresses: []string{"192.0.2.2"}}),
		awsObs(t, "aws.acm", acmARN, model.ObsACMCert, acm),
		lb(t, func(p *payload.LBPolicy) { p.Scheme = "internal" }),
		// The same load balancer's listener on another port fronts nothing that was scanned.
		lb(t, func(p *payload.LBPolicy) { p.ARN, p.ListenerPort, p.Scheme = listener+"-8443", 8443, "internal" }),
		awsObs(t, "aws.cloudfront", dist.ARN, model.ObsCloudFrontDist, dist),
		awsObs(t, "aws.apigateway", api.ARN, model.ObsAPIGWDomain, api),
	)

	// Rule 1: one certificate asset and one key asset, with evidence from both sources.
	count := map[model.AssetType]int{}
	for _, a := range inv.Assets {
		count[a.Type]++
	}
	if count[model.AssetCertificate] != 1 || count[model.AssetKey] != 1 || count[model.AssetEndpoint] != 2 || count[model.AssetCloudResource] != 4 {
		t.Errorf("assets by type: %v", count)
	}
	certAsset := asset(t, inv, model.AssetCertificate, leaf.SHA256Cert)
	if certAsset.Labels[inventory.LabelARN] != acmARN || certAsset.Labels[inventory.LabelCertSubject] != "CN=shop.example.com" ||
		certAsset.Labels[inventory.LabelCertPosition] != payload.PositionLeaf || certAsset.Labels[inventory.LabelOwnerTag] != "team-web" ||
		certAsset.Labels[inventory.LabelCertNotAfter] != notAfter.Format(time.RFC3339) {
		t.Errorf("certificate %+v", certAsset)
	}
	var certUses []string
	for _, u := range inv.Uses {
		if u.Asset != certAsset.Ref {
			continue
		}
		var sources []string
		for _, e := range u.Evidence {
			sources = append(sources, e.Source)
		}
		certUses = append(certUses, u.Context+" "+u.Algorithm+" "+strings.Join(sources, "+"))
		if u.Confidence != 1 {
			t.Errorf("confidence %v of %+v", u.Confidence, u.UseKey)
		}
	}
	if want := []string{"cert-key rsa-2048 aws.acm+external.tls", "cert-sig rsa aws.acm+external.tls"}; !slices.Equal(certUses, want) {
		t.Errorf("certificate uses %v, want %v", certUses, want)
	}
	if got := rules(inv, leaf.SHA256Cert); !slices.Equal(got, []string{"pq.cert.classical"}) {
		t.Errorf("certificate rules %v", got)
	}

	// Rules 2 and 3.
	name := func(r inventory.Ref) string {
		for short, natural := range map[string]string{
			"cert": leaf.SHA256Cert, "key": leaf.SHA256SPKI, "listener": listener, "listener-8443": listener + "-8443", "dist": dist.ARN, "api": api.ARN,
		} {
			if r.Natural == natural {
				return short
			}
		}
		return r.Natural
	}
	want := []string{
		"api terminates-with cert", "cert uses-key key", "dist terminates-with cert", "listener terminates-with cert",
		"listener-8443 terminates-with cert", "shop.example.com:443 fronted-by listener", "shop.example.com:443 presents cert",
	}
	got := links(inv, name)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("links:\n got %v\nwant %v", got, want)
	}
	if owner := asset(t, inv, model.AssetEndpoint, "shop.example.com:443").Labels[inventory.LabelOwnerTag]; owner != "team-web" {
		t.Errorf("the endpoint's owner tag is %q, want the load balancer's", owner)
	}
	if owner, set := asset(t, inv, model.AssetEndpoint, "other.example.com:443").Labels[inventory.LabelOwnerTag]; set {
		t.Errorf("other.example.com has the owner tag %q", owner)
	}

	// Rule 4: reached by the external scanner, or public by its kind; otherwise internal.
	for natural, want := range map[string]model.Exposure{
		listener: model.ExposureInternet, listener + "-8443": model.ExposureInternal, dist.ARN: model.ExposureInternet,
		api.ARN: model.ExposureInternal, leaf.SHA256Cert: model.ExposureInternet, leaf.SHA256SPKI: model.ExposureInternet,
	} {
		for _, a := range inv.Assets {
			if a.Natural == natural && a.Exposure != want {
				t.Errorf("%s exposure %s, want %s", name(a.Ref), a.Exposure, want)
			}
		}
	}
	// The scanned endpoint decides the listener's score: internet, not internal.
	for _, f := range inv.Findings {
		if f.RuleID == "pq.lb.classical-policy" && (f.Asset.Natural == listener) != (f.RiskFactors.Exposure == 1) {
			t.Errorf("%+v", f)
		}
	}
}

func TestDisabledDistribution(t *testing.T) {
	leaf := cert("old.example.com", nil)
	dist := payload.CloudFrontDist{ID: "E9", ARN: "arn:aws:cloudfront::" + account + ":distribution/E9", DomainName: "d999.cloudfront.net", ACMARN: acmARN}
	inv := build(t, options(), awsObs(t, "aws.cloudfront", dist.ARN, model.ObsCloudFrontDist, dist),
		awsObs(t, "aws.acm", acmARN, model.ObsACMCert, payload.ACMCert{
			ARN: acmARN, KeyAlgorithm: "EC_prime256v1", Status: "ISSUED", SHA256Cert: leaf.SHA256Cert, SHA256SPKI: leaf.SHA256SPKI,
		}))
	for _, a := range inv.Assets {
		if a.Exposure != model.ExposureInternal {
			t.Errorf("%s %s exposure %s, want internal: the distribution is disabled", a.Type, a.Name, a.Exposure)
		}
	}
	if len(inv.Links) != 2 {
		t.Errorf("links %+v", inv.Links)
	}
}

func TestAWSCertificates(t *testing.T) {
	soon := now.AddDate(0, 0, 10)
	iam := payload.IAMServerCert{
		ARN: "arn:aws:iam::" + account + ":server-certificate/legacy", Name: "legacy", NotAfter: &soon, KeyAlgorithm: "RSA", KeyBits: 1024,
		SignatureAlgorithm: "SHA1-RSA", SHA256Cert: fingerprint("iam cert"), SHA256SPKI: fingerprint("iam key"),
	}
	t.Run("an IAM certificate gets the certificate rules", func(t *testing.T) {
		inv := build(t, options(), awsObs(t, "aws.iam", iam.ARN, model.ObsIAMServerCert, iam))
		want := []string{"hygiene.cert.expiring", "hygiene.cert.sha1-sig", "hygiene.cert.weak-key", "pq.cert.classical"}
		if got := rules(inv, iam.SHA256Cert); !slices.Equal(got, want) {
			t.Errorf("rules %v, want %v", got, want)
		}
		// Nothing uses it and nothing reached it.
		if a := asset(t, inv, model.AssetCertificate, iam.SHA256Cert); a.Exposure != model.ExposureInternal || a.Name != "legacy" {
			t.Errorf("%+v", a)
		}
	})
	t.Run("a certificate that is not issued yet yields nothing", func(t *testing.T) {
		inv := build(t, options(), awsObs(t, "aws.acm", acmARN, model.ObsACMCert,
			payload.ACMCert{ARN: acmARN, KeyAlgorithm: "RSA_2048", Status: "PENDING_VALIDATION", Domains: []string{"new.example.com"}}),
			lb(t, nil))
		if len(inv.Assets) != 1 || len(inv.Links) != 0 {
			t.Errorf("assets %+v, links %+v", inv.Assets, inv.Links)
		}
	})
	t.Run("an elliptic-curve ACM certificate is the one the probe saw", func(t *testing.T) {
		leaf := cert("ec.example.com", nil)
		inv := build(t, options(), observation(t, "ec.example.com", model.ObsCertificate, leaf),
			awsObs(t, "aws.acm", acmARN, model.ObsACMCert, payload.ACMCert{
				ARN: acmARN, KeyAlgorithm: "EC_prime256v1", SignatureAlgorithm: "SHA256WITHECDSA", Status: "ISSUED",
				SHA256Cert: leaf.SHA256Cert, SHA256SPKI: leaf.SHA256SPKI,
			}))
		for _, u := range inv.Uses {
			if len(u.Evidence) != 2 {
				t.Errorf("use %s %s has evidence from %d sources", u.Context, u.Algorithm, len(u.Evidence))
			}
		}
		if len(inv.Uses) != 2 {
			t.Errorf("uses %+v", inv.Uses)
		}
	})
}

func TestBadAWSAndCodeObservations(t *testing.T) {
	for name, o := range map[string]model.Observation{
		"KMS key without an ARN":               awsObs(t, "aws.kms", "", model.ObsKMSKey, payload.KMSKey{KeySpec: "RSA_2048"}),
		"KMS key without a spec":               awsObs(t, "aws.kms", kmsARN, model.ObsKMSKey, payload.KMSKey{ARN: kmsARN}),
		"ACM certificate without an ARN":       awsObs(t, "aws.acm", "", model.ObsACMCert, payload.ACMCert{SHA256Cert: fingerprint("a"), SHA256SPKI: fingerprint("b")}),
		"ACM certificate with half its hashes": awsObs(t, "aws.acm", acmARN, model.ObsACMCert, payload.ACMCert{ARN: acmARN, SHA256Cert: fingerprint("a")}),
		"listener without an ARN":              awsObs(t, "aws.elbv2", "", model.ObsLBPolicy, payload.LBPolicy{PolicyName: "p"}),
		"distribution without an ARN":          awsObs(t, "aws.cloudfront", "", model.ObsCloudFrontDist, payload.CloudFrontDist{ID: "E1"}),
		"API domain without an ARN":            awsObs(t, "aws.apigateway", "", model.ObsAPIGWDomain, payload.APIGWDomain{Name: "api.example.com"}),
		"IAM certificate without an ARN":       awsObs(t, "aws.iam", "", model.ObsIAMServerCert, payload.IAMServerCert{Name: "x"}),
		"code match without a repo":            match(t, func(m *payload.CodeMatch) { m.Repo = "" }),
		"code match without a line":            match(t, func(m *payload.CodeMatch) { m.Line = 0 }),
		"dependency without a repo":            dep(t, "1.0", nil, func(d *payload.Dependency) { d.Repo = "" }),
		"dependency without a name":            dep(t, "1.0", nil, func(d *payload.Dependency) { d.Name = "" }),
		"a payload that is not an object":      {Source: "aws.kms", ObservedAt: now, Kind: model.ObsKMSKey, PayloadVersion: 1, Payload: []byte(`[]`)},
		"a payload version from the future": func() model.Observation {
			o := kms(t, "RSA_2048", "SIGN_VERIFY", nil)
			o.PayloadVersion = 99
			return o
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			inv, errs := engine(t).Build([]model.Observation{o, handshake(t, "ok.example.com", "X25519")}, options())
			if len(errs) != 1 || !strings.Contains(errs[0].Error(), "observation 0") {
				t.Errorf("errors %v", errs)
			}
			// The observation after the bad one still counts.
			if len(inv.Assets) != 1 {
				t.Errorf("assets %+v", inv.Assets)
			}
		})
	}
}

// The observations the AWS collector's own golden test produces, run through
// the core: every kind the collector emits has a normalizer.
func TestAWSGolden(t *testing.T) {
	const in, golden = "../../../test/golden/aws/observations.json", "../../../test/golden/aws/inventory.json"
	raw, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}
	var recorded struct {
		Observations []struct {
			Source         string          `json:"source"`
			Kind           model.ObsKind   `json:"kind"`
			ARN            string          `json:"arn"`
			PayloadVersion int             `json:"payload_version"`
			Payload        json.RawMessage `json:"payload"`
		} `json:"observations"`
	}
	if err := json.Unmarshal(raw, &recorded); err != nil {
		t.Fatal(err)
	}
	var observations []model.Observation
	for _, o := range recorded.Observations {
		observations = append(observations, model.Observation{
			Source: o.Source, ObservedAt: now, Subject: model.SubjectRef{ARN: o.ARN}, Kind: o.Kind, PayloadVersion: o.PayloadVersion, Payload: o.Payload,
		})
	}
	if len(observations) == 0 {
		t.Fatal("no observations in " + in)
	}
	inv := build(t, options(), observations...)
	got, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile(golden, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the inventory differs from %s; if the change is intended, run\n  go test ./internal/core/pipeline/ -run TestAWSGolden -update\n--- got ---\n%s", golden, got)
	}
}
