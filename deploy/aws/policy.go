// Package awspolicy holds the IAM policy a customer attaches to the role
// Cryptomap assumes, so the dashboard can serve the exact file the AWS
// collector is tested against (internal/collector/aws/policy_test.go).
package awspolicy

import _ "embed" // the policy file

// ReadOnly is readonly-policy.json: every action the AWS collector calls,
// and nothing that writes.
//
//go:embed readonly-policy.json
var ReadOnly []byte
