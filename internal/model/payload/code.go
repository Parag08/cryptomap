package payload

import "time"

// Versions of the code payload structs. See the note in external.go.
const (
	CodeMatchVersion = 1
)

// CodeMatch is one place in a repository where a rule of rules/semgrep
// matched. The hints come from the rule's metadata; the core classifies.
type CodeMatch struct {
	Repo string `json:"repo"`
	// Commit is the commit scanned; empty for a directory that is not a git
	// repository.
	Commit  string `json:"commit,omitempty"`
	Path    string `json:"path"`
	Line    int    `json:"line"`
	EndLine int    `json:"end_line"`
	RuleID  string `json:"rule_id"`
	// AlgorithmHint, PurposeHint and FindingRuleHint are the rule's
	// algorithm, purpose and cryptomap_rule metadata.
	AlgorithmHint   string `json:"algorithm_hint"`
	PurposeHint     string `json:"purpose_hint"`
	FindingRuleHint string `json:"finding_rule_hint"`
	// Snippet is the first lines of the match with secrets redacted.
	Snippet  string `json:"snippet"`
	Language string `json:"language,omitempty"`
	// FileMTime is when the file last changed: the time of the last commit
	// that touched it, or its modification time outside git.
	FileMTime *time.Time `json:"file_mtime,omitempty"`
	// LowConfidence marks a path that is likely not production code (tests,
	// vendored code, examples).
	LowConfidence bool `json:"low_confidence"`
}
