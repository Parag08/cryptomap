package auth

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
)

// Roles a user can hold.
const (
	RoleAdmin  = "admin"
	RoleMember = "member"
)

// ValidRole reports whether role is one a user can hold.
func ValidRole(role string) bool { return role == RoleAdmin || role == RoleMember }

// User is an account as stored.
type User struct {
	ID           uuid.UUID
	OrgID        uuid.UUID
	Email        string
	PasswordHash string
	Role         string
	DisabledAt   *time.Time
}

// Identity is the signed-in user of a request. OrgID scopes every query the
// request makes.
type Identity struct {
	UserID  uuid.UUID
	OrgID   uuid.UUID
	OrgName string
	Email   string
	Role    string
	// TokenID is set when the request came with an API token, not a session.
	// The request then acts for the user who created the token, within Scopes.
	TokenID *uuid.UUID
	Scopes  []string
}

// Can reports whether the request may do what scope covers. A session may do
// everything its user may; a token only what its scopes say.
func (id Identity) Can(scope string) bool {
	return id.TokenID == nil || slices.Contains(id.Scopes, scope)
}

type ctxKey struct{}

// WithIdentity returns ctx carrying the signed-in user.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// FromContext returns the signed-in user, if the request has one.
func FromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(ctxKey{}).(Identity)
	return id, ok
}
