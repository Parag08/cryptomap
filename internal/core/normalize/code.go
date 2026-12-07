package normalize

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

func init() {
	register(model.ObsCodeMatch, payload.CodeMatchVersion, codeMatch)
	register(model.ObsDependency, payload.DependencyVersion, dependency)
}

const (
	// configRulePrefix starts the id of a Semgrep rule that reads a
	// configuration file (nginx, sshd, Terraform) and not program code.
	configRulePrefix = "cryptomap.config."
	// noFindingRule is the cryptomap_rule of a match kept for the inventory only.
	noFindingRule = "none"
	// unknownAlgorithm is the algorithm of a match whose algorithm depends
	// on a value the Semgrep rule cannot see.
	unknownAlgorithm = "unknown"
)

// protocolVersion matches the algorithm hint of a rule about a protocol
// version (TLSv1.0, SSLv3): it names no algorithm.
var protocolVersion = regexp.MustCompile(`(?i)^(?:tls|ssl)v?\d`)

func repoAsset(repo string) (inventory.Asset, error) {
	if repo == "" {
		return inventory.Asset{}, errors.New("payload has no repo")
	}
	return inventory.Asset{
		Ref: inventory.Ref{Type: model.AssetRepo, Natural: repo}, Name: repo,
		// Where code runs is not known from the code (ARCHITECTURE §5.4 rule 4).
		Exposure: model.ExposureUnknown,
	}, nil
}

// codeConfidence is the C factor of a Semgrep match (RISK_MODEL §1b).
func (n *Normalizer) codeConfidence(p payload.CodeMatch, o model.Observation) float64 {
	switch {
	case p.LowConfidence:
		return n.confidence.CodeLow
	case strings.HasPrefix(p.RuleID, configRulePrefix):
		return n.confidence.ConfigFile
	// A file whose age is not known is not assumed to be live code.
	case p.FileMTime == nil || !p.FileMTime.After(o.ObservedAt.AddDate(-n.confidence.CodeOldYears, 0, 0)):
		return n.confidence.CodeOld
	}
	return n.confidence.CodeRecent
}

// codeMatch yields the Repo asset and a CodeLocation asset (repo@path:line)
// with one use: the algorithm the Semgrep rule names, in context "code-call",
// or "configured" for a configuration file. The use carries the finding rule
// the Semgrep rule is evidence for. A match about a protocol version names no
// algorithm; its finding rule goes on the asset instead.
func codeMatch(n *Normalizer, o model.Observation, index int) (inventory.Batch, error) {
	var p payload.CodeMatch
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, err
	}
	repo, err := repoAsset(p.Repo)
	if err != nil {
		return inventory.Batch{}, err
	}
	if p.Path == "" || p.Line < 1 {
		return inventory.Batch{}, errors.New("code match without a path and a line")
	}
	where := p.Path + ":" + strconv.Itoa(p.Line)
	ref := inventory.Ref{Type: model.AssetCodeLocation, Natural: p.Repo + "@" + where}
	labels := map[string]string{
		inventory.LabelCodeRepo: p.Repo, inventory.LabelCodePath: p.Path, inventory.LabelCodeLine: strconv.Itoa(p.Line),
	}
	if p.Language != "" {
		labels[inventory.LabelCodeLanguage] = p.Language
	}
	if p.Commit != "" {
		labels[inventory.LabelCodeCommit] = p.Commit
	}
	b := inventory.Batch{
		Assets: []inventory.Asset{repo, {Ref: ref, Name: where, Exposure: model.ExposureUnknown, Labels: labels}},
		Links:  []inventory.Link{{From: repo.Ref, To: ref, Relation: model.RelationContains}},
	}
	rule := p.FindingRuleHint
	if rule == noFindingRule {
		rule = ""
	}
	if protocolVersion.MatchString(p.AlgorithmHint) {
		if rule != "" {
			labels[inventory.LabelCodeFindingRules] = rule
		}
		return b, nil
	}
	var a classify.Algorithm
	if p.AlgorithmHint == unknownAlgorithm || p.AlgorithmHint == "" {
		a = classify.Algorithm{ID: classify.UnknownID, Status: model.StatusUnknown, Raw: p.AlgorithmHint}
	} else {
		a, _ = n.reg.Resolve(p.AlgorithmHint, classify.Hints{})
	}
	purpose := model.Purpose(p.PurposeHint)
	if !purpose.Valid() {
		purpose = model.PurposeUnknown
	}
	context := model.ContextCodeCall
	if strings.HasPrefix(p.RuleID, configRulePrefix) {
		context = model.ContextConfigured
	}
	use := n.useWith(n.codeConfidence(p, o), ref, a, purpose, context, o, index, map[string]any{
		"rule_id": p.RuleID, "path": p.Path, "line": p.Line, "end_line": p.EndLine, "commit": p.Commit, "snippet": p.Snippet,
	})
	if rule != "" {
		use.FindingRules = []string{rule}
	}
	b.Uses = []inventory.Use{use}
	return b, nil
}

// dependency yields the Repo asset and a Dependency asset
// (repo:ecosystem:package) linked depends-on. A library is not an algorithm,
// so the asset has no crypto use: what the manifests say about it is in its
// labels, which the rule pq.dep.no-pq-support reads. A repository that names
// several versions of one package has one asset that lists them all.
func dependency(n *Normalizer, o model.Observation, _ int) (inventory.Batch, error) {
	var p payload.Dependency
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, err
	}
	repo, err := repoAsset(p.Repo)
	if err != nil {
		return inventory.Batch{}, err
	}
	if p.Ecosystem == "" || p.Name == "" {
		return inventory.Batch{}, errors.New("dependency without an ecosystem and a name")
	}
	ref := inventory.Ref{Type: model.AssetDependency, Natural: p.Repo + ":" + p.Ecosystem + ":" + p.Name}
	labels := map[string]string{inventory.LabelDepEcosystem: p.Ecosystem, inventory.LabelDepName: p.Name}
	// The labels that are sets are comma-separated, so a value with a comma
	// (no version or path should have one) is left out of them.
	set := func(label, v string) {
		if v != "" && !strings.Contains(v, ",") {
			labels[label] = v
		}
	}
	set(inventory.LabelDepVersions, p.Version)
	set(inventory.LabelDepManifests, p.ManifestPath)
	if p.PQMinVersion != "" {
		labels[inventory.LabelDepPQMinVersion] = p.PQMinVersion
	}
	if p.MeetsPQMin != nil && !*p.MeetsPQMin {
		// A library with no post-quantum release lacks it at any version,
		// also when the manifest fixes none.
		if set(inventory.LabelDepBelowPQMin, p.Version); p.Version == "" {
			labels[inventory.LabelDepBelowPQMin] = inventory.AnyVersion
		}
		// A manifest is a configuration file; one under a test or vendor
		// path says little about what ships.
		confidence := n.confidence.ConfigFile
		if p.LowConfidence {
			confidence = n.confidence.CodeLow
		}
		labels[inventory.LabelDepConfidence] = strconv.FormatFloat(confidence, 'f', -1, 64)
	}
	return inventory.Batch{
		Assets: []inventory.Asset{repo, {Ref: ref, Name: p.Name, Exposure: model.ExposureUnknown, Labels: labels}},
		Links:  []inventory.Link{{From: repo.Ref, To: ref, Relation: model.RelationDependsOn}},
	}, nil
}
