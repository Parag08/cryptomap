package store

import "errors"

// Errors every store implementation returns, so callers never depend on a
// driver's own.
var (
	// ErrNotFound means the row does not exist in this organization.
	ErrNotFound = errors.New("not found")
	// ErrConflict means a unique key is already taken.
	ErrConflict = errors.New("already exists")
	// ErrInvalid means the row is missing a required field or has an unknown value.
	ErrInvalid = errors.New("invalid")
)
