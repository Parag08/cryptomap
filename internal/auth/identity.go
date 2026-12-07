package auth

import (
	"context"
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
