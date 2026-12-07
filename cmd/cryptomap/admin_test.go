package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Parag08/cryptomap/internal/config"
)

// runWithStdin runs a command with text piped to stdin, as
// `echo password | cryptomap admin ...` does.
func runWithStdin(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestAdminUsageErrors(t *testing.T) {
	t.Setenv("CRYPTOMAP_ENV", "production") // do not read a developer's .env
	t.Setenv("CRYPTOMAP_DATABASE_URL", "")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"unknown subcommand", []string{"admin", "create-usr"}, "create-usr"},
		{"create-user without --email", []string{"admin", "create-user"}, `"email" not set`},
		{"reset-password without --email", []string{"admin", "reset-password"}, `"email" not set`},
		{"create-user without a database", []string{"admin", "create-user", "--email", "a@example.com"}, "CRYPTOMAP_DATABASE_URL is required"},
		{"reset-password without a database", []string{"admin", "reset-password", "--email", "a@example.com"}, "CRYPTOMAP_DATABASE_URL is required"},
		// A password flag would put the password in shell history and `ps`.
		{"no password flag on create-user", []string{"admin", "create-user", "--email", "a@example.com", "--password", "x"}, "unknown flag"},
		{"no password flag on reset-password", []string{"admin", "reset-password", "--email", "a@example.com", "--password", "x"}, "unknown flag"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := runWithStdin(t, "some password 123\n", tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want an error containing %q", err, tt.want)
			}
		})
	}
}

func TestAdminDoesNotPrintPasswords(t *testing.T) {
	t.Setenv("CRYPTOMAP_ENV", "production")
	t.Setenv("CRYPTOMAP_DATABASE_URL", "postgres://u:s3cr3t-db@127.0.0.1:1/x?sslmode=disable&connect_timeout=2")
	out, err := runWithStdin(t, "s3cr3t-user-password\n", "admin", "create-user", "--email", "a@example.com")
	if err == nil {
		t.Fatal("want an error for an unreachable database")
	}
	if got := err.Error() + out; strings.Contains(got, "s3cr3t") {
		t.Errorf("a password leaked: %s", got)
	}
}

func TestHashParams(t *testing.T) {
	p, err := hashParams(config.Auth{Argon2MemoryKiB: 19456, Argon2Time: 2, Argon2Threads: 1})
	if err != nil || p.MemoryKiB != 19456 || p.Time != 2 || p.Threads != 1 {
		t.Errorf("got %+v, %v", p, err)
	}
	for name, a := range map[string]config.Auth{
		"threads": {Argon2MemoryKiB: 19456, Argon2Time: 2, Argon2Threads: 256},
		"memory":  {Argon2MemoryKiB: 1 << 32, Argon2Time: 2, Argon2Threads: 1},
		"time":    {Argon2MemoryKiB: 19456, Argon2Time: 1 << 32, Argon2Threads: 1},
	} {
		if _, err := hashParams(a); err == nil || !strings.Contains(err.Error(), "CRYPTOMAP_ARGON2_") {
			t.Errorf("%s out of range: got %v", name, err)
		}
	}
}
