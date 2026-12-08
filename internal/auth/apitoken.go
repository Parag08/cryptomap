package auth

import (
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Scopes an API token can hold. A session is not limited by scopes.
const (
	// ScopeRead reads the inventory, findings, scans and exports.
	ScopeRead = "read"
	// ScopeWrite adds sources, starts scans, edits assets and accepts findings.
	ScopeWrite = "write"
	// ScopePush stores the results of a scan run somewhere else.
	ScopePush = "push"
)

// Scopes lists every scope, in the order they are shown.
func Scopes() []string { return []string{ScopeRead, ScopeWrite, ScopePush} }

// ValidScope reports whether scope is one a token can hold.
func ValidScope(scope string) bool { return slices.Contains(Scopes(), scope) }

// APITokenPrefix starts every API token, so that one found in a log or a
// repository can be recognized for what it is.
const APITokenPrefix = "cmt_"

// APIToken is a token as stored: everything but the token itself.
type APIToken struct {
	ID             uuid.UUID
	OrgID          uuid.UUID
	CreatedBy      uuid.UUID
	CreatedByEmail string
	Name           string
	Scopes         []string
	ExpiresAt      *time.Time // nil: no expiry
	CreatedAt      time.Time
	LastUsedAt     *time.Time
	RevokedAt      *time.Time
}

// Live reports whether the token is accepted at now.
func (t APIToken) Live(now time.Time) bool {
	return t.RevokedAt == nil && (t.ExpiresAt == nil || t.ExpiresAt.After(now))
}

// NewAPIToken returns a random API token and the hash to store for it.
func NewAPIToken() (token string, hash []byte) {
	token, _ = NewToken()
	token = APITokenPrefix + token
	return token, HashToken(token)
}

// IsAPIToken reports whether s has the form of an API token.
func IsAPIToken(s string) bool { return strings.HasPrefix(s, APITokenPrefix) }
