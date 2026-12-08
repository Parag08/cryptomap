package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/secrets"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/memory"
)

func credentialBox(t *testing.T, fill byte) *secrets.Box {
	t.Helper()
	b, err := secrets.New(bytes.Repeat([]byte{fill}, secrets.KeyLen))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type failingSealer struct{}

func (failingSealer) Seal(secrets.Value, []byte) ([]byte, error) {
	return nil, errors.New("no entropy")
}

func (failingSealer) Open([]byte, []byte) (secrets.Value, error) {
	return secrets.Value{}, errors.New("unused")
}

func TestCredentials(t *testing.T) {
	const secret = `{"role_arn":"arn:aws:iam::123456789012:role/cryptomap","external_id":"s3cr3t-external-id"}`
	ctx := context.Background()
	st := memory.New()
	org, other := uuid.New(), uuid.New()
	newSource := func(org uuid.UUID, ref string) uuid.UUID {
		s, err := st.CreateSource(ctx, org, model.Source{Kind: "aws", Ref: ref}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	src, second, foreign := newSource(org, "111111111111"), newSource(org, "222222222222"), newSource(other, "333333333333")
	creds := NewCredentials(st, credentialBox(t, 1))

	if _, err := creds.Get(ctx, org, src); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("a new source: %v, want ErrNoCredentials", err)
	}
	if err := creds.Set(ctx, org, src, secrets.NewValue([]byte(secret))); err != nil {
		t.Fatal(err)
	}
	got, err := creds.Get(ctx, org, src)
	if err != nil || string(got.Reveal()) != secret {
		t.Fatalf("got %q, %v", got.Reveal(), err)
	}
	// At rest it is not the plaintext.
	sealed, err := st.SourceConfig(ctx, org, src)
	if err != nil || len(sealed) == 0 || bytes.Contains(sealed, []byte("s3cr3t")) {
		t.Fatalf("stored config %q, %v", sealed, err)
	}

	t.Run("failures", func(t *testing.T) {
		// A sealed value copied to another row does not open there.
		if err := st.SetSourceConfig(ctx, org, second, sealed); err != nil {
			t.Fatal(err)
		}
		if err := st.SetSourceConfig(ctx, other, foreign, sealed); err != nil {
			t.Fatal(err)
		}
		corrupt := bytes.Clone(sealed)
		corrupt[len(corrupt)-1] ^= 1
		rotated := NewCredentials(st, credentialBox(t, 2))
		var log bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&log, nil))
		for _, tc := range []struct {
			name string
			do   func() error
			want error
		}{
			{"copied to another source", func() error { _, err := creds.Get(ctx, org, second); return err }, secrets.ErrTampered},
			{"copied to another organization", func() error { _, err := creds.Get(ctx, other, foreign); return err }, secrets.ErrTampered},
			{"the server key changed", func() error { _, err := rotated.Get(ctx, org, src); return err }, secrets.ErrUnknownKey},
			{"corrupted at rest", func() error {
				if err := st.SetSourceConfig(ctx, org, second, corrupt); err != nil {
					return err
				}
				_, err := creds.Get(ctx, org, second)
				return err
			}, secrets.ErrTampered},
			{"another organization's source", func() error { _, err := creds.Get(ctx, other, src); return err }, store.ErrNotFound},
			{"set on another organization's source", func() error {
				return creds.Set(ctx, other, src, secrets.NewValue([]byte(secret)))
			}, store.ErrNotFound},
			{"unknown source", func() error { _, err := creds.Get(ctx, org, uuid.New()); return err }, store.ErrNotFound},
			{"remove from an unknown source", func() error { return creds.Remove(ctx, org, uuid.New()) }, store.ErrNotFound},
		} {
			err := tc.do()
			if !errors.Is(err, tc.want) {
				t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
			}
			logger.Error("credentials", "case", tc.name, "err", err)
		}
		err := NewCredentials(st, failingSealer{}).Set(ctx, org, src, secrets.NewValue([]byte(secret)))
		if err == nil || !strings.Contains(err.Error(), "no entropy") {
			t.Errorf("a failed seal: %v", err)
		}
		logger.Error("credentials", "err", err)
		// No error names the secret, and the refused writes left it alone.
		if strings.Contains(log.String(), "s3cr3t") {
			t.Errorf("an error carries the secret:\n%s", log.String())
		}
		if got, err := creds.Get(ctx, org, src); err != nil || string(got.Reveal()) != secret {
			t.Errorf("after the failures: %q, %v", got.Reveal(), err)
		}
	})

	if err := creds.Remove(ctx, org, src); err != nil {
		t.Fatal(err)
	}
	if _, err := creds.Get(ctx, org, src); !errors.Is(err, ErrNoCredentials) {
		t.Errorf("after removal: %v, want ErrNoCredentials", err)
	}
}
