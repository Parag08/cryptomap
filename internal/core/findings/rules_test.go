package findings

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/core/risk"
)

func TestLoadEmbeddedRules(t *testing.T) {
	m, err := risk.Load(data.FS(""))
	if err != nil {
		t.Fatal(err)
	}
	e, err := Load(data.FS(""), m)
	if err != nil {
		t.Fatal(err)
	}
	// Every TLS and certificate rule of docs/RISK_MODEL.md §3 and §4.
	want := []string{
		"pq.kex.classical-only", "pq.kex.draft-kyber", "pq.cert.classical", "pq.unknown",
		"pq.ssh.classical-kex", "hygiene.ssh.weak-algos",
		"hygiene.cert.expired", "hygiene.cert.expiring", "hygiene.tls.legacy-version", "hygiene.tls.no-tls13",
		"hygiene.cert.weak-key", "hygiene.cert.sha1-sig", "hygiene.cert.self-signed-public",
	}
	got := map[string]bool{}
	for _, r := range e.Rules() {
		got[r.ID] = true
	}
	for _, id := range want {
		if !got[id] {
			t.Errorf("rule %s is missing from rules.yaml", id)
		}
	}
	// Every predicate is used by a rule, so none is dead code.
	used := map[string]bool{}
	for _, r := range e.Rules() {
		used[r.When] = true
	}
	for name := range predicates {
		if !used[name] {
			t.Errorf("predicate %s is not used by any rule", name)
		}
	}
}

func TestLoadRejects(t *testing.T) {
	m, err := risk.Load(data.FS(""))
	if err != nil {
		t.Fatal(err)
	}
	const pq = "  - {id: a, kind: pq, when: cert-classical, wave: now, difficulty: config, title: T, recommendation: R}\n"
	rule := func(fields string) string { return "version: 1\nrules:\n  - {" + fields + "}\n" }
	for name, tc := range map[string]struct {
		yaml string
		want string
	}{
		"not YAML":                {"{", "parse rules.yaml"},
		"unknown field":           {rule("id: a, colour: red"), "field colour not found"},
		"second document":         {"version: 1\nrules:\n" + pq + "---\nversion: 2\n", "one YAML document"},
		"no version":              {"rules:\n" + pq, "version must be 1 or more"},
		"no rules":                {"version: 1\n", "no rules"},
		"no id":                   {rule("kind: pq, when: cert-classical, wave: now, difficulty: config, title: T, recommendation: R"), "rules[0] has no id"},
		"duplicate id":            {"version: 1\nrules:\n" + pq + pq, `rule "a" is declared twice`},
		"unknown protocol":        {rule("id: a, kind: pq, protocols: [gopher], when: unknown-algorithm, wave: now, difficulty: config, title: T, recommendation: R"), `unknown protocol "gopher"`},
		"ssh-offers without list": {rule("id: a, kind: hygiene, when: ssh-offers, wave: now, severity: low, title: T, recommendation: R"), "needs algorithms"},
		"ssh-offers bad pattern":  {rule("id: a, kind: hygiene, when: ssh-offers, params: {algorithms: ['[a']}, wave: now, severity: low, title: T, recommendation: R"), "bad pattern"},
		"unknown predicate":       {rule("id: a, kind: pq, when: full-moon, wave: now, difficulty: config, title: T, recommendation: R"), `unknown predicate "full-moon"`},
		"unknown asset type":      {rule("id: a, kind: pq, asset: toaster, when: cert-classical, wave: now, difficulty: config, title: T, recommendation: R"), `unknown asset type "toaster"`},
		"unknown wave":            {rule("id: a, kind: pq, when: cert-classical, wave: later, difficulty: config, title: T, recommendation: R"), "wave must be now, next or blocked"},
		"no title":                {rule("id: a, kind: pq, when: cert-classical, wave: now, difficulty: config, recommendation: R"), "needs a title and a recommendation"},
		"unknown kind":            {rule("id: a, kind: vibes, when: cert-classical, wave: now, title: T, recommendation: R"), "kind must be pq or hygiene"},
		"pq without difficulty":   {rule("id: a, kind: pq, when: cert-classical, wave: now, title: T, recommendation: R"), "difficulty must be config, code or vendor"},
		"pq with severity":        {rule("id: a, kind: pq, when: cert-classical, wave: now, difficulty: config, severity: high, title: T, recommendation: R"), "remove severity"},
		"hygiene, no severity":    {rule("id: a, kind: hygiene, when: cert-expired, wave: now, title: T, recommendation: R"), `unknown severity ""`},
		"hygiene and difficulty":  {rule("id: a, kind: hygiene, when: cert-expired, wave: now, severity: high, difficulty: code, title: T, recommendation: R"), "difficulty applies to pq rules only"},
		"version rule, no list":   {rule("id: a, kind: hygiene, when: tls-version-accepted, wave: now, severity: high, title: T, recommendation: R"), "params need versions"},
		"missing rule, no list":   {rule("id: a, kind: hygiene, when: tls-version-missing, wave: now, severity: high, title: T, recommendation: R"), "params need versions"},
		"weak key, no bits":       {rule("id: a, kind: hygiene, when: cert-weak-key, params: {algorithms: [rsa]}, wave: now, severity: high, title: T, recommendation: R"), "params need algorithms and min_bits"},
		"weak hash, no hashes":    {rule("id: a, kind: hygiene, when: cert-weak-signature-hash, wave: now, severity: high, title: T, recommendation: R"), "params need hashes"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(fstest.MapFS{File: {Data: []byte(tc.yaml)}}, m)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
	if _, err := Load(fstest.MapFS{}, m); err == nil || !strings.Contains(err.Error(), "read rules.yaml") {
		t.Errorf("missing file: %v", err)
	}
}
