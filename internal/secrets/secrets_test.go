package secrets_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Parag08/cryptomap/internal/secrets"
)

func key(fill byte) []byte { return bytes.Repeat([]byte{fill}, secrets.KeyLen) }

func box(t *testing.T, k []byte) *secrets.Box {
	t.Helper()
	b, err := secrets.New(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNewRefusesAKeyOfTheWrongLength(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 64} {
		_, err := secrets.New(make([]byte, n))
		if err == nil {
			t.Errorf("%d bytes: no error", n)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	b := box(t, key(1))
	for _, tc := range []struct {
		name           string
		plain, context []byte
	}{
		{"credentials", []byte(`{"role_arn":"arn:aws:iam::123456789012:role/cryptomap","external_id":"s3cr3t"}`), []byte("source-1")},
		{"empty value", nil, []byte("source-1")},
		{"no context", []byte("token"), nil},
		{"large", bytes.Repeat([]byte("x"), 1<<16), []byte("source-1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sealed, err := b.Seal(secrets.NewValue(tc.plain), tc.context)
			if err != nil {
				t.Fatal(err)
			}
			if len(tc.plain) > 8 && bytes.Contains(sealed, tc.plain) {
				t.Error("the sealed value contains the plaintext")
			}
			got, err := b.Open(sealed, tc.context)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Reveal(), tc.plain) {
				t.Errorf("opened %q, want %q", got.Reveal(), tc.plain)
			}
			// Another box with the same server key opens it: the key is derived, not random.
			if _, err := box(t, key(1)).Open(sealed, tc.context); err != nil {
				t.Errorf("a second box with the same key: %v", err)
			}
		})
	}
}

func TestSealUsesAFreshNonce(t *testing.T) {
	b := box(t, key(1))
	seen := map[string]bool{}
	for range 100 {
		sealed, err := b.Seal(secrets.NewValue([]byte("same")), nil)
		if err != nil {
			t.Fatal(err)
		}
		if seen[string(sealed)] {
			t.Fatal("two seals of one value are identical")
		}
		seen[string(sealed)] = true
	}
}

func TestOpenFailures(t *testing.T) {
	b := box(t, key(1))
	context := []byte("source-1")
	sealed, err := b.Seal(secrets.NewValue([]byte("AKIAEXAMPLE/secret")), context)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(i int) []byte {
		out := bytes.Clone(sealed)
		out[i] ^= 0x01
		return out
	}
	for _, tc := range []struct {
		name    string
		box     *secrets.Box
		sealed  []byte
		context []byte
		want    error
	}{
		{"wrong key", box(t, key(2)), sealed, context, secrets.ErrUnknownKey},
		{"key id changed", b, flip(1), context, secrets.ErrUnknownKey},
		{"nonce changed", b, flip(5), context, secrets.ErrTampered},
		{"ciphertext changed", b, flip(17), context, secrets.ErrTampered},
		{"tag changed", b, flip(len(sealed) - 1), context, secrets.ErrTampered},
		{"truncated", b, sealed[:len(sealed)-1], context, secrets.ErrTampered},
		{"extended", b, append(bytes.Clone(sealed), 0), context, secrets.ErrTampered},
		{"another context", b, sealed, []byte("source-2"), secrets.ErrTampered},
		{"no context", b, sealed, nil, secrets.ErrTampered},
		{"unknown version", b, flip(0), context, secrets.ErrMalformed},
		{"too short", b, sealed[:20], context, secrets.ErrMalformed},
		{"empty", b, nil, context, secrets.ErrMalformed},
		{"plaintext stored by mistake", b, []byte(`{"external_id":"s3cr3t","padding":"................"}`), context, secrets.ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.box.Open(tc.sealed, tc.context)
			if !errors.Is(err, tc.want) {
				t.Errorf("error %v, want %v", err, tc.want)
			}
			if got.Reveal() != nil {
				t.Errorf("a failed open returned %q", got.Reveal())
			}
		})
	}
	// Every single-bit change anywhere in the value is caught.
	for i := range sealed {
		if _, err := b.Open(flip(i), context); err == nil {
			t.Errorf("a changed byte %d opened", i)
		}
	}
}

// Nothing the package hands out puts a secret in a log line, whichever way it
// is logged.
func TestNoSecretInLogs(t *testing.T) {
	const secret, serverKey = "s3cr3t-external-id", "KKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK"
	b := box(t, []byte(serverKey))
	v := secrets.NewValue([]byte(secret))
	sealed, err := b.Seal(v, nil)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := b.Open(sealed, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongKey := box(t, key(2)).Open(sealed, nil)
	_, tampered := b.Open(sealed, []byte("elsewhere"))
	_, malformed := b.Open([]byte(secret+secret+secret), nil)
	_, badKey := secrets.New([]byte(serverKey + "K"))

	var out bytes.Buffer
	for _, h := range []slog.Handler{
		slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}),
		slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}),
	} {
		log := slog.New(h)
		log.Info("value", "v", v, "pointer", &v, "opened", opened, "group", slog.GroupValue(slog.Any("v", v)))
		log.Info("struct", "config", struct {
			Name   string
			Secret secrets.Value
		}{"aws", v})
		log.Info("box", "box", b, "value", *b)
		log.Error("errors", "wrong_key", wrongKey, "tampered", tampered, "malformed", malformed, "bad_key", badKey)
		log.Debug(fmt.Sprintf("%v %+v %#v %s %q %x %d", v, v, v, v, v, v, v))
		log.Debug(fmt.Sprintf("%v %+v %#v %s", b, b, b, b))
	}
	j, err := json.Marshal(map[string]any{"v": v, "p": &v})
	if err != nil {
		t.Fatal(err)
	}
	out.Write(j)

	logged := out.String()
	for _, forbidden := range []string{secret, fmt.Sprintf("%x", secret), serverKey, fmt.Sprintf("%x", serverKey)} {
		if strings.Contains(logged, forbidden) {
			t.Errorf("the log contains %q:\n%s", forbidden, logged)
		}
	}
	// The secret's bytes as a decimal list, as %v prints a []byte.
	if strings.Contains(logged, "115 51 99 114") {
		t.Errorf("the log contains the secret's bytes:\n%s", logged)
	}
	if !strings.Contains(logged, "[redacted]") {
		t.Errorf("nothing was redacted:\n%s", logged)
	}
	if string(v.Reveal()) != secret {
		t.Error("Reveal does not return the secret")
	}
}
