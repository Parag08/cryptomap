package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/secrets"
)

// ErrNoCredentials means the source has no stored connector credentials.
var ErrNoCredentials = errors.New("the source has no credentials")

// CredentialStore is the persistence Credentials needs.
type CredentialStore interface {
	SetSourceConfig(ctx context.Context, orgID, id uuid.UUID, sealed []byte) error
	SourceConfig(ctx context.Context, orgID, id uuid.UUID) ([]byte, error)
}

// Sealer encrypts and decrypts (secrets.Box).
type Sealer interface {
	Seal(v secrets.Value, context []byte) ([]byte, error)
	Open(sealed, context []byte) (secrets.Value, error)
}

// Credentials keeps the connector credentials of sources, encrypted at rest
// (sources.config_encrypted). They are never logged and never returned by the
// API (docs/ARCHITECTURE.md §9): only a collector about to connect reads them.
type Credentials struct {
	store CredentialStore
	box   Sealer
}

// NewCredentials returns the use case.
func NewCredentials(st CredentialStore, box Sealer) *Credentials {
	return &Credentials{store: st, box: box}
}

// credentialContext binds a sealed value to its source: copied to another
// source's row, or another organization's, it does not open.
func credentialContext(orgID, sourceID uuid.UUID) []byte {
	return []byte("source config " + orgID.String() + "/" + sourceID.String())
}

// Set encrypts and stores the source's credentials, replacing any it had.
func (c *Credentials) Set(ctx context.Context, orgID, sourceID uuid.UUID, v secrets.Value) error {
	sealed, err := c.box.Seal(v, credentialContext(orgID, sourceID))
	if err != nil {
		return fmt.Errorf("encrypt credentials of source %s: %w", sourceID, err)
	}
	if err := c.store.SetSourceConfig(ctx, orgID, sourceID, sealed); err != nil {
		return fmt.Errorf("store credentials: %w", err)
	}
	return nil
}

// Get returns the source's credentials, or ErrNoCredentials.
func (c *Credentials) Get(ctx context.Context, orgID, sourceID uuid.UUID) (secrets.Value, error) {
	sealed, err := c.store.SourceConfig(ctx, orgID, sourceID)
	if err != nil {
		return secrets.Value{}, fmt.Errorf("read credentials: %w", err)
	}
	if sealed == nil {
		return secrets.Value{}, fmt.Errorf("source %s: %w", sourceID, ErrNoCredentials)
	}
	v, err := c.box.Open(sealed, credentialContext(orgID, sourceID))
	if err != nil {
		return secrets.Value{}, fmt.Errorf("decrypt credentials of source %s: %w", sourceID, err)
	}
	return v, nil
}

// Remove deletes the source's credentials.
func (c *Credentials) Remove(ctx context.Context, orgID, sourceID uuid.UUID) error {
	if err := c.store.SetSourceConfig(ctx, orgID, sourceID, nil); err != nil {
		return fmt.Errorf("remove credentials: %w", err)
	}
	return nil
}
