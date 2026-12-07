// Package classify assigns a quantum status to each algorithm from data/algorithms.yaml.
//
// The registry file is the only place algorithms are listed; this package
// loads it, checks it, and resolves the spellings collectors emit to one
// canonical entry. docs/CLASSIFICATION.md defines the format.
package classify
