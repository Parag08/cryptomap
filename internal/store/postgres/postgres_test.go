package postgres_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Parag08/cryptomap/internal/store/postgres"
)

// The driver quotes the connection string in parse errors and does not redact
// every spelling of the password, so its message must never reach the caller.
func TestInvalidURLDoesNotLeakPassword(t *testing.T) {
	for _, url := range []string{
		"host=localhost password = s3cr3t-pw port=abc",
		"host=localhost password=s3cr3t-pw sslmode=bogus",
		"postgres://u:s3cr3t-pw@localhost:abc/x",
		"postgres://u:s3cr3t-pw@localhost/x?pool_health_check_period=0s",
		"postgres://u:s3cr3t-pw@localhost/x?pool_health_check_period=-1s",
	} {
		_, mErr := postgres.NewMigrator(url)
		_, oErr := postgres.Open(context.Background(), url)
		for _, err := range []error{mErr, oErr} {
			if !errors.Is(err, postgres.ErrInvalidURL) {
				t.Errorf("%q: got %v, want ErrInvalidURL", url, err)
			}
			if err != nil && strings.Contains(err.Error(), "s3cr3t") {
				t.Errorf("password leaked: %v", err)
			}
		}
	}
}
